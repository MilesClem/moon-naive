use super::{
    Error, Result,
    certificate::{self, Candidate, Validator, VerifiedBundle},
    dns::DnsProvider,
    http::Http,
    now,
    persist::{DiskStore, Journal, Lease, LeasePhase, Order as SavedOrder, State, StoreFailure},
    random_below,
};
use instant_acme::{
    Account, AuthorizationStatus, CertificateIdentifier, ChallengeType, Identifier, NewOrder,
    OrderStatus,
};
use moon_naive_core::config::Config;
use rustls_pki_types::CertificateDer;
use std::{sync::atomic::Ordering, time::Duration};

/// Consecutive authoritative DNS API reads confirming an absent marker before
/// `CreateUncertain` is safely resolved (prevents permanent deadlock on dropped
/// POSTs while preserving delayed-write safety on early retries).
const MAX_UNCERTAIN_CHECKS: u32 = 3;

#[derive(Debug, PartialEq, Eq)]
pub enum Tick {
    Idle,
    Installed,
    RetryScheduled,
}

struct IssuerSlot {
    label: &'static str,
    journal_file: String,
    http: Http,
    journal: Journal,
    account: Option<Account>,
    accounts: super::account::AccountClient,
}

fn validate_directory_uri(directory: &str) -> Result<()> {
    let uri: ::http::Uri = directory.parse()?;
    if uri.scheme_str() != Some("https")
        || uri.host().is_none()
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
    {
        return Err("invalid ACME HTTPS directory".into());
    }
    Ok(())
}

fn namespace_hash(directory: &str, domain: &str) -> String {
    boring::sha::sha256(format!("{directory}\0{domain}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct JournalSpec<'a> {
    journal_file: &'a str,
    domain: &'a str,
    directory: &'a str,
    dns_identity: &'a str,
    requires_eab: bool,
    eab_inline: Option<&'a moon_naive_core::config::EabCredentials>,
    eab_file: Option<&'a std::path::Path>,
}

fn load_and_validate_journal(state: &State, spec: &JournalSpec<'_>) -> Result<Journal> {
    let mut journal = state
        .load_named(spec.journal_file)?
        .unwrap_or_else(|| Journal {
            version: 1,
            domain: spec.domain.to_owned(),
            directory: spec.directory.to_owned(),
            dns_identity: spec.dns_identity.to_owned(),
            ..Journal::default()
        });
    if !matches!(journal.version, 1..=3)
        || journal.domain != spec.domain
        || journal.directory != spec.directory
        || journal.dns_identity != spec.dns_identity
        || journal.leases.len() > 1
    {
        return Err(
            "ACME journal identity/version mismatch; do not discard pending DNS cleanup".into(),
        );
    }
    journal.version = 3;
    let needs_registration =
        journal.account.is_none() && journal.account_id.is_none() && journal.account_key.is_empty();
    let has_eab = spec.eab_inline.is_some() || spec.eab_file.is_some();
    if needs_registration && spec.requires_eab && !has_eab {
        return Err(
            "initial registration with this issuer requires acme.eab or \
             eab_credentials_file; an existing account recovers without it"
                .into(),
        );
    }
    if needs_registration && let Some(path) = spec.eab_file {
        super::account::load_credentials(path)?;
    }
    if needs_registration && let Some(value) = spec.eab_inline {
        value.validate()?;
    }
    Ok(journal)
}

/// Run on a dedicated control runtime/process: journal fsync never runs on a
/// future data-plane worker. No listener is opened by this manager.
pub struct Manager<P> {
    pub(crate) health_path: std::path::PathBuf,
    bundle: Option<VerifiedBundle>,
    provider: P,
    validator: Validator,
    store: DiskStore,
    state: State,
    primary: IssuerSlot,
    fallback: Option<IssuerSlot>,
    active_fallback: bool,
    fallback_after_failures: u32,
    fallback_cooldown_secs: u64,
    fallback_until: u64,
    challenge_domain: Option<String>,
    window: u64,
    initial_retry: u64,
    max_retry: u64,
    operation_timeout: Duration,
    poll_interval: Duration,
    suspended: bool,
    phase: &'static str,
    deadline: tokio::time::Instant,
}

impl<P: DnsProvider> Manager<P> {
    pub fn open(config: &Config, provider: P, http: Http) -> Result<Self> {
        let fallback_http = if let Some(fb) = &config.acme.fallback {
            if let Some(ca) = fb.directory_ca_file.as_deref() {
                Some(Http::new(
                    Some(ca),
                    Duration::from_secs(config.acme.request_timeout_secs),
                )?)
            } else {
                Some(http.with_independent_retry_after())
            }
        } else {
            None
        };
        Self::open_with_fallback_http(config, provider, http, fallback_http)
    }

    pub fn open_with_fallback_http(
        config: &Config,
        provider: P,
        http: Http,
        fallback_http: Option<Http>,
    ) -> Result<Self> {
        config.validate()?;
        if !config.acme.accept_terms {
            return Err("live ACME requires accept_terms = true (including staging)".into());
        }
        let domain = config.domain.to_ascii_lowercase();
        let primary_dir = config.acme.directory().to_owned();
        validate_directory_uri(&primary_dir)?;
        let primary_ns = namespace_hash(&primary_dir, &domain);
        let primary_file = State::journal_filename(&primary_ns)?;
        let state = State::open(&config.state_dir.join("acme"), &primary_ns)?;

        let fallback_meta = if let Some(fb) = &config.acme.fallback {
            let fb_dir = fb.directory(config.acme.environment).to_owned();
            validate_directory_uri(&fb_dir)?;
            let fb_ns = namespace_hash(&fb_dir, &domain);
            let fb_file = State::journal_filename(&fb_ns)?;
            Some((fb, fb_dir, fb_file))
        } else {
            None
        };

        if let Some((_, _, ref fb_file)) = fallback_meta {
            state.check_other_journals_except(&[primary_file.as_str(), fb_file.as_str()])?;
        } else {
            state.check_other_journals_except(&[primary_file.as_str()])?;
        }

        let dns_identity = provider.identity();
        let primary_journal = load_and_validate_journal(
            &state,
            &JournalSpec {
                journal_file: &primary_file,
                domain: &domain,
                directory: &primary_dir,
                dns_identity: &dns_identity,
                requires_eab: config.acme.requires_eab_for_registration(),
                eab_inline: config.acme.eab.as_ref(),
                eab_file: config.acme.eab_credentials_file.as_deref(),
            },
        )?;
        let primary = IssuerSlot {
            label: "primary",
            journal_file: primary_file,
            http: http.clone(),
            journal: primary_journal,
            account: None,
            accounts: super::account::AccountClient::new(config, http.clone()),
        };

        let (fallback, fallback_after_failures, fallback_cooldown_secs) =
            if let Some((fb, fb_dir, fb_file)) = fallback_meta {
                let fb_http = fallback_http.unwrap_or_else(|| http.with_independent_retry_after());
                let fb_journal = load_and_validate_journal(
                    &state,
                    &JournalSpec {
                        journal_file: &fb_file,
                        domain: &domain,
                        directory: &fb_dir,
                        dns_identity: &dns_identity,
                        requires_eab: fb.requires_eab_for_registration(),
                        eab_inline: fb.eab.as_ref(),
                        eab_file: fb.eab_credentials_file.as_deref(),
                    },
                )?;
                let slot = IssuerSlot {
                    label: "fallback",
                    journal_file: fb_file,
                    http: fb_http.clone(),
                    journal: fb_journal,
                    account: None,
                    accounts: super::account::AccountClient::for_fallback(config, fb, fb_http),
                };
                (Some(slot), fb.after_failures, fb.cooldown_secs)
            } else {
                (None, u32::MAX, 0)
            };

        let active_fallback = fallback.as_ref().is_some_and(|fb| {
            primary.journal.leases.is_empty()
                && primary.journal.order.is_none()
                && (!fb.journal.leases.is_empty() || fb.journal.order.is_some())
        });

        let validator = Validator::for_config(config)?;
        let store = DiskStore::open(&config.state_dir.join("certificates"))?;
        let mut manager = Self {
            health_path: config.state_dir.join("acme/WORKER"),
            bundle: None,
            provider,
            validator,
            store,
            state,
            primary,
            fallback,
            active_fallback,
            fallback_after_failures,
            fallback_cooldown_secs,
            fallback_until: 0,
            challenge_domain: config
                .acme
                .dns_challenge_domain
                .as_deref()
                .map(str::to_ascii_lowercase),
            window: config.acme.renew_before_secs,
            initial_retry: config.acme.retry_initial_secs,
            max_retry: config.acme.retry_max_secs,
            operation_timeout: Duration::from_secs(config.acme.operation_timeout_secs),
            poll_interval: Duration::from_secs(config.acme.poll_interval_secs),
            suspended: false,
            phase: "startup",
            deadline: tokio::time::Instant::now(),
        };

        if let Some(stored) = manager.store.read_current()? {
            // Never trust the plaintext lifetime metadata for readiness.
            if let Ok(bundle) = manager.validator.verify(stored.candidate, now()) {
                if bundle.lifetime() != stored.lifetime {
                    return Err("stored certificate lifetime metadata mismatch".into());
                }
                let default_renew = bundle.lifetime().renew_at(manager.window);
                let key_bytes = &bundle.material().key_pem;
                for slot in [&mut manager.primary]
                    .into_iter()
                    .chain(manager.fallback.as_mut())
                {
                    if slot.journal.renew_at == 0 {
                        slot.journal.renew_at = default_renew;
                    }
                    if slot
                        .journal
                        .order
                        .as_ref()
                        .is_some_and(|order| order.key_pem.as_bytes() == key_bytes.as_slice())
                    {
                        // Crash after CURRENT commit, before journal completion.
                        slot.journal.order = None;
                        slot.journal.next_attempt = 0;
                        slot.journal.failures = 0;
                        slot.journal.renew_at = default_renew;
                        slot.journal.ari_window = None;
                        slot.journal.ari_selected = None;
                        slot.journal.ari_check_at = 0;
                    }
                }
                manager.bundle = Some(bundle);
            }
        }
        manager.persist_all()?;
        Ok(manager)
    }

    fn slot(&self) -> &IssuerSlot {
        if self.active_fallback {
            self.fallback.as_ref().unwrap_or(&self.primary)
        } else {
            &self.primary
        }
    }

    fn slot_mut(&mut self) -> &mut IssuerSlot {
        if self.active_fallback
            && let Some(fb) = self.fallback.as_mut()
        {
            fb
        } else {
            &mut self.primary
        }
    }

    fn persist(&mut self) -> Result<()> {
        let (file, journal) = {
            let slot = self.slot();
            (slot.journal_file.clone(), &slot.journal)
        };
        if let Err(error) = self.state.save_named(&file, journal) {
            self.suspended = true;
            return Err(error);
        }
        Ok(())
    }

    fn persist_all(&mut self) -> Result<()> {
        if let Err(error) = self
            .state
            .save_named(&self.primary.journal_file, &self.primary.journal)
        {
            self.suspended = true;
            return Err(error);
        }
        if let Some(fb) = &self.fallback
            && let Err(error) = self.state.save_named(&fb.journal_file, &fb.journal)
        {
            self.suspended = true;
            return Err(error);
        }
        Ok(())
    }

    pub fn active_issuer(&self) -> &'static str {
        self.slot().label
    }

    pub fn retry_certificate(&mut self) -> Result<()> {
        let slot = self.slot_mut();
        slot.journal.blocked_certificate = None;
        slot.journal.next_attempt = 0;
        self.persist()
    }

    pub fn next_attempt(&self) -> u64 {
        self.slot().journal.next_attempt
    }

    pub fn renew_at(&self) -> u64 {
        self.slot().journal.renew_at
    }

    pub fn current(&self, at: u64) -> Option<&VerifiedBundle> {
        self.bundle.as_ref().filter(|b| b.lifetime().valid_at(at))
    }

    pub fn ready(&self) -> bool {
        self.current(now()).is_some()
    }

    pub fn last_failure_phase(&self) -> &str {
        self.slot()
            .journal
            .last_failure_phase
            .as_deref()
            .unwrap_or("none")
    }

    pub async fn cleanup(&mut self) -> Result<()> {
        if self.suspended {
            return Err("ACME state durability uncertain; cleanup suspended".into());
        }
        let original = self.active_fallback;
        let first_res = self.cleanup_active_slot().await;
        if self.fallback.is_some() {
            self.active_fallback = !original;
            let second_res = self.cleanup_active_slot().await;
            self.active_fallback = original;
            first_res?;
            second_res?;
            return Ok(());
        }
        first_res
    }

    async fn cleanup_active_slot(&mut self) -> Result<()> {
        if self
            .slot()
            .journal
            .leases
            .iter()
            .any(|lease| matches!(lease.phase, LeasePhase::Created | LeasePhase::Validating))
        {
            if self.slot().journal.next_attempt > now()
                || self.slot().http.retry_after.load(Ordering::Relaxed) > now()
            {
                return Ok(());
            }
            let Some(url) = self
                .slot()
                .journal
                .order
                .as_ref()
                .filter(|o| !o.url.is_empty())
                .map(|o| o.url.clone())
            else {
                return Err(
                    "validation lease has no original order; retain for investigation".into(),
                );
            };
            self.account().await?;
            match self
                .slot()
                .account
                .as_ref()
                .ok_or("ACME account unavailable after restoration")?
                .order(url.clone())
                .await
            {
                Ok(mut order) => {
                    if order.state().status == OrderStatus::Pending {
                        let mut found = false;
                        let mut authorizations = order.authorizations();
                        while let Some(authorization) = authorizations.next().await {
                            let mut authorization = authorization?;
                            found = true;
                            if authorization.identifier().to_string() != self.slot().journal.domain
                            {
                                return Err("cleanup authorization identity mismatch".into());
                            }
                            if authorization.status == AuthorizationStatus::Pending {
                                let challenge = authorization
                                    .challenge(ChallengeType::Dns01)
                                    .ok_or("original DNS challenge missing")?;
                                if challenge.key_authorization()?.dns_value()
                                    != self.slot().journal.leases[0].value
                                {
                                    return Err(
                                        "cleanup DNS challenge changed; retain ownership".into()
                                    );
                                }
                                if matches!(
                                    challenge.status,
                                    instant_acme::ChallengeStatus::Pending
                                        | instant_acme::ChallengeStatus::Processing
                                ) {
                                    return Ok(());
                                }
                            }
                        }
                        if !found {
                            return Err("pending order has no authorization evidence".into());
                        }
                    }
                }
                Err(instant_acme::Error::Response {
                    url: failed,
                    status: 404,
                    method: http::Method::POST,
                    ..
                }) if failed == url => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.cleanup_finished().await
    }

    async fn cleanup_finished(&mut self) -> Result<()> {
        while let Some(mut lease) = self.slot().journal.leases.first().cloned() {
            if lease.phase == LeasePhase::Preparing {
                self.slot_mut().journal.leases.remove(0);
                self.persist()?;
                continue;
            }
            self.provider.recover(&mut lease).await?;
            if lease.phase == LeasePhase::Created || lease.record_id.is_some() {
                lease.phase = LeasePhase::DeleteUncertain;
                self.slot_mut().journal.leases[0] = lease.clone();
                self.persist()?;
            }
            self.provider.cleanup(&lease).await?;
            self.slot_mut().journal.leases.remove(0);
            self.persist()?;
        }
        Ok(())
    }

    fn maybe_failover(&mut self, reason: &str) -> Result<bool> {
        if self.fallback.is_none() || self.suspended {
            return Ok(false);
        }
        let failures = self.slot().journal.failures;
        if failures < self.fallback_after_failures || !self.slot().journal.leases.is_empty() {
            return Ok(false);
        }
        let from = self.active_issuer();
        self.slot_mut().journal.order = None;
        self.persist()?;

        self.active_fallback = !self.active_fallback;
        let to = self.active_issuer();
        if self.active_fallback {
            self.fallback_until = now().saturating_add(self.fallback_cooldown_secs);
        }
        let target = self.slot_mut();
        target.journal.next_attempt = 0;
        target.journal.failures = 0;
        target.http.retry_after.store(0, Ordering::Relaxed);
        self.persist()?;
        eprintln!("event=acme_failover from={from} to={to} failures={failures} reason={reason}");
        Ok(true)
    }

    pub async fn tick(&mut self) -> Result<Tick> {
        if self.suspended {
            return Err("ACME state durability uncertain; restart and reconcile CURRENT".into());
        }
        let time = now();
        // On a new renewal cycle after cooldown expires, prefer primary CA again.
        if self.active_fallback
            && self.ready()
            && self.slot().journal.order.is_none()
            && self.slot().journal.leases.is_empty()
            && time >= self.slot().journal.renew_at
            && time >= self.fallback_until
        {
            self.active_fallback = false;
            self.primary.journal.failures = 0;
            self.primary.journal.next_attempt = 0;
            self.primary.http.retry_after.store(0, Ordering::Relaxed);
            self.persist()?;
            eprintln!("event=acme_failback from=fallback to=primary");
        }
        if time < self.slot().journal.next_attempt {
            return Ok(Tick::Idle);
        }
        self.slot().http.retry_after.store(0, Ordering::Relaxed);
        self.deadline = tokio::time::Instant::now() + self.operation_timeout;
        let result = tokio::time::timeout(self.operation_timeout, self.reconcile())
            .await
            .map_err(|_| -> Error { "ACME operation deadline exceeded".into() })
            .and_then(|r| r);
        match result {
            Ok(tick) => Ok(tick),
            Err(_) if !self.suspended => {
                let phase = self.phase;
                let retry_after = self.slot().http.retry_after.load(Ordering::Relaxed);
                let initial_retry = self.initial_retry;
                let max_retry = self.max_retry;
                let slot = self.slot_mut();
                slot.journal.last_failure_phase = Some(phase.into());
                // Preserve mutation/validation state. Recovery runs inside the next
                // operation's budget; timeout must not start another 30s network phase.
                let base = initial_retry
                    .saturating_mul(
                        1_u64
                            .checked_shl(slot.journal.failures.min(63))
                            .unwrap_or(u64::MAX),
                    )
                    .min(max_retry);
                slot.journal.failures = slot.journal.failures.saturating_add(1);
                let delay = base.saturating_add(random_below(base / 5 + 1)?);
                slot.journal.next_attempt = now()
                    .saturating_add(delay)
                    // A durable order wait survives errors and transport observation resets.
                    .max(slot.journal.next_attempt)
                    .max(retry_after);
                self.persist()?;
                let _ = self.maybe_failover(phase)?;
                Ok(Tick::RetryScheduled)
            }
            Err(error) => Err(error),
        }
    }

    async fn account(&mut self) -> Result<()> {
        if self.slot().account.is_some() {
            return Ok(());
        }
        self.phase = "account";
        self.slot_mut().journal.next_attempt = now().saturating_add(self.initial_retry);
        self.persist()?;
        let state = &self.state;
        let suspended = &mut self.suspended;
        let slot = if self.active_fallback
            && let Some(fb) = self.fallback.as_mut()
        {
            fb
        } else {
            &mut self.primary
        };
        let file = slot.journal_file.clone();
        slot.account = Some(
            slot.accounts
                .restore_or_create(&mut slot.journal, |journal| {
                    state
                        .save_named(&file, journal)
                        .inspect_err(|_| *suspended = true)
                })
                .await?,
        );
        Ok(())
    }

    async fn reconcile(&mut self) -> Result<Tick> {
        self.phase = "dns-cleanup";
        if self.slot().journal.order.is_none() {
            self.cleanup_active_slot().await?;
        }
        if let Some(blocked) = &self.slot().journal.blocked_certificate {
            if blocked.retry_at.is_none_or(|at| now() < at) {
                return Ok(Tick::Idle);
            }
            self.slot_mut().journal.blocked_certificate = None;
            self.persist()?;
        }
        if self.ready()
            && self.slot().journal.order.is_none()
            && now() < self.slot().journal.renew_at
        {
            if now() >= self.slot().journal.ari_check_at {
                self.account().await?;
                self.update_ari().await;
                self.persist()?;
            }
            return Ok(Tick::Idle);
        }
        self.account().await?;
        if self.slot().journal.order.is_none() {
            let domain = self.slot().journal.domain.clone();
            let (key_pem, csr) = certificate::csr(&domain)?;
            self.slot_mut().journal.order = Some(SavedOrder {
                url: String::new(),
                key_pem,
                csr,
            });
        }
        if self
            .slot()
            .journal
            .order
            .as_ref()
            .ok_or("ACME order missing during reconciliation")?
            .url
            .is_empty()
        {
            self.phase = "new-order";
            // newOrder has no protocol idempotency token. A crash in its response
            // gap is bounded by this persistent cooldown, not called exactly-once.
            self.slot_mut().journal.next_attempt = now().saturating_add(self.initial_retry);
            self.persist()?;
            let identifiers = [Identifier::Dns(self.slot().journal.domain.clone())];
            let mut request = NewOrder::new(&identifiers);
            let old_id = self.certificate_id();
            if let Some(id) = old_id {
                request = request.replaces(id);
            }
            let account = self
                .slot()
                .account
                .as_ref()
                .ok_or("ACME account unavailable after restoration")?;
            let order = match account.new_order(&request).await {
                Err(instant_acme::Error::Unsupported(_)) => {
                    account.new_order(&NewOrder::new(&identifiers)).await?
                }
                result => result?,
            };
            self.slot_mut()
                .journal
                .order
                .as_mut()
                .ok_or("ACME order missing after creation")?
                .url = order.url().into();
            self.persist()?;
        }
        let saved_url = self
            .slot()
            .journal
            .order
            .as_ref()
            .ok_or("ACME order missing during reconciliation")?
            .url
            .clone();
        self.phase = "recover-order";
        let mut order = match self
            .slot()
            .account
            .as_ref()
            .ok_or("ACME account unavailable during order restoration")?
            .order(saved_url.clone())
            .await
        {
            Ok(order) => order,
            Err(error) => {
                if matches!(&error, instant_acme::Error::Response {url,status:404,method:http::Method::POST,..} if url == &saved_url)
                {
                    self.cleanup_finished().await?;
                    self.slot_mut().journal.order = None;
                    self.persist()?;
                }
                return Err(error.into());
            }
        };
        if order.state().status == OrderStatus::Invalid {
            self.cleanup_finished().await?;
            self.slot_mut().journal.order = None;
            self.persist()?;
            return Err("ACME order invalid; retry will create a fresh order".into());
        }
        if order.state().status == OrderStatus::Pending {
            self.phase = "authorization";
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                let domain = authorization.identifier().to_string();
                if domain != self.slot().journal.domain {
                    return Err("ACME authorization returned unexpected identifier".into());
                }
                if authorization.status == AuthorizationStatus::Valid {
                    continue;
                }
                if authorization.status != AuthorizationStatus::Pending {
                    return Err("ACME authorization no longer pending".into());
                }
                let mut challenge = authorization
                    .challenge(ChallengeType::Dns01)
                    .ok_or("CA did not offer DNS-01")?;
                let name = self
                    .challenge_domain
                    .clone()
                    .unwrap_or_else(|| format!("_acme-challenge.{domain}"));
                let value = challenge.key_authorization()?.dns_value();
                let mut lease = if let Some(lease) = self.slot().journal.leases.first() {
                    if lease.name != name || lease.value != value {
                        return Err(
                            "original DNS challenge identity changed; retain ownership evidence"
                                .into(),
                        );
                    }
                    lease.clone()
                } else {
                    Lease {
                        name,
                        value,
                        marker: format!("moon-naive-acme-{:016x}", random_below(u64::MAX)?),
                        phase: LeasePhase::Preparing,
                        ..Lease::default()
                    }
                };
                if self.slot().journal.leases.is_empty() {
                    self.slot_mut().journal.leases.push(lease.clone());
                    self.persist()?;
                }
                if lease.phase == LeasePhase::Validating {
                    // The durable ACK intent may precede the actual POST after a crash.
                    // Repeating set_ready on a still-Pending challenge is permitted.
                    if challenge.status == instant_acme::ChallengeStatus::Pending {
                        challenge.set_ready().await?;
                    }
                    continue;
                }
                if lease.phase == LeasePhase::CreateUncertain {
                    match self.provider.recover(&mut lease).await {
                        Ok(()) => {
                            lease.uncertain_checks = 0;
                            self.slot_mut().journal.leases[0] = lease.clone();
                            self.persist()?;
                        }
                        Err(error) => {
                            lease.uncertain_checks = lease.uncertain_checks.saturating_add(1);
                            if lease.uncertain_checks >= MAX_UNCERTAIN_CHECKS {
                                lease.phase = LeasePhase::Preparing;
                                lease.uncertain_checks = 0;
                                self.slot_mut().journal.leases[0] = lease.clone();
                                self.persist()?;
                            } else {
                                self.slot_mut().journal.leases[0] = lease.clone();
                                self.persist()?;
                                return Err(error);
                            }
                        }
                    }
                }
                if lease.phase == LeasePhase::Preparing {
                    self.phase = "dns-prepare";
                    self.provider.prepare(&mut lease).await?;
                    lease.phase = LeasePhase::CreateUncertain;
                    lease.uncertain_checks = 0;
                    self.slot_mut().journal.leases[0] = lease.clone();
                    self.persist()?;
                    self.phase = "dns-present";
                    let result = self.provider.present(&mut lease).await;
                    self.slot_mut().journal.leases[0] = lease.clone();
                    self.persist()?;
                    result?;
                }
                lease.phase = LeasePhase::Created;
                lease.uncertain_checks = 0;
                self.slot_mut().journal.leases[0] = lease.clone();
                self.persist()?;
                self.phase = "dns-propagation";
                while !self.provider.propagated(&lease).await? {
                    tokio::time::sleep(self.poll_interval).await;
                }
                self.phase = "challenge-ready";
                lease.phase = LeasePhase::Validating;
                self.slot_mut().journal.leases[0] = lease;
                self.persist()?;
                challenge.set_ready().await?;
            }
            self.phase = "order-ready";
            let status = self.poll_order(&mut order, OrderStatus::Pending).await?;
            if status != OrderStatus::Ready {
                self.cleanup_finished().await?;
                self.slot_mut().journal.order = None;
                self.persist()?;
                return Err("ACME order failed validation".into());
            }
        }
        self.phase = "dns-cleanup";
        self.cleanup_finished().await?;
        if order.state().status == OrderStatus::Ready {
            self.phase = "finalize";
            let csr = self
                .slot()
                .journal
                .order
                .as_ref()
                .ok_or("ACME order missing during reconciliation")?
                .csr
                .clone();
            order.finalize_csr(&csr).await?;
        }
        self.phase = "certificate-download";
        self.poll_order(&mut order, OrderStatus::Processing).await?;
        let chain = order.certificate().await?.ok_or("certificate not ready")?;
        let candidate = Candidate {
            chain_pem: chain.into_bytes(),
            key_pem: self
                .slot()
                .journal
                .order
                .as_ref()
                .ok_or("ACME order missing during certificate download")?
                .key_pem
                .as_bytes()
                .to_vec(),
        };
        self.phase = "certificate-validation";
        let evidence = super::persist::BlockedCertificate::evidence(&candidate.chain_pem);
        let outcome = self
            .validator
            .download(candidate, now(), self.window)
            .unwrap_or_else(|error| {
                let category = if error.downcast_ref::<std::io::Error>().is_some() {
                    "local-trust-configuration-error"
                } else if error.to_string()
                    == "certificate chain, identity or validity verification failed"
                {
                    "chain-or-local-trust-needs-investigation"
                } else {
                    "invalid-certificate-material"
                };
                certificate::Download::Blocked {
                    category,
                    retry_at: None,
                }
            });
        let bundle = match outcome {
            certificate::Download::Usable(bundle) => bundle,
            certificate::Download::Blocked { category, retry_at } => {
                let slot = self.slot_mut();
                slot.journal.blocked_certificate = Some(super::persist::BlockedCertificate {
                    category: category.into(),
                    retry_at,
                    ..evidence
                });
                slot.journal.last_failure_phase = Some(category.into());
                slot.journal.failures = slot.journal.failures.saturating_add(1);
                self.persist()?;
                let _ = self.maybe_failover(category)?;
                return Ok(Tick::RetryScheduled);
            }
            certificate::Download::Obsolete(lifetime) => {
                self.phase = "completed-certificate-obsolete";
                let retry_at = now()
                    .saturating_add(self.max_retry)
                    .max(self.slot().http.retry_after.load(Ordering::Relaxed));
                self.slot_mut()
                    .journal
                    .retire_completed(now(), lifetime.not_after, retry_at)?;
                // No new order until retirement and cooldown are durable. A failed
                // save suspends this manager; restart reconciles the old journal.
                self.persist()?;
                return Ok(Tick::RetryScheduled);
            }
        };
        let lifetime = bundle.lifetime();
        self.phase = "certificate-install";
        if let Err(failure) = self.store.install(&bundle) {
            if failure == StoreFailure::CommitUncertain {
                self.suspended = true;
            }
            return Err("certificate generation commit failed".into());
        }
        self.bundle = Some(bundle);
        let fallback_renew = lifetime.renew_at(self.window);
        let next_renew = fallback_renew.saturating_sub(random_below(
            ((lifetime.not_after - fallback_renew) / 10).max(1),
        )?);
        {
            let slot = self.slot_mut();
            slot.journal.order = None;
            slot.journal.next_attempt = 0;
            slot.journal.failures = 0;
            slot.journal.last_failure_phase = None;
            slot.journal.renew_at = next_renew;
            slot.journal.ari_window = None;
            slot.journal.ari_selected = None;
        }
        if self.active_fallback {
            self.fallback_until = now().saturating_add(self.fallback_cooldown_secs);
            self.primary.journal.renew_at = next_renew;
            self.primary.journal.failures = 0;
            self.primary.journal.next_attempt = 0;
        } else if let Some(fb) = self.fallback.as_mut() {
            fb.journal.renew_at = next_renew;
            fb.journal.failures = 0;
        }
        self.persist_all()?;
        self.update_ari().await;
        let synced_renew = self.slot().journal.renew_at;
        if self.active_fallback {
            self.primary.journal.renew_at = synced_renew;
        } else if let Some(fb) = self.fallback.as_mut() {
            fb.journal.renew_at = synced_renew;
        }
        self.persist_all()?;
        Ok(Tick::Installed)
    }

    // Manager owns durable scheduling; the library still owns every ACME/JWS request.
    // Persist before sleeping, including refresh waits, so cancellation cannot erase them.
    async fn poll_order(
        &mut self,
        order: &mut instant_acme::Order,
        waiting: OrderStatus,
    ) -> Result<OrderStatus> {
        // Preserve the library's default 250ms, 2x fallback; DNS propagation
        // has its separate configured poll interval.
        let mut fallback = Duration::from_millis(250);
        while order.state().status == waiting {
            let delay = match order.retry_after() {
                instant_acme::RetryAfter::At(at) => at
                    .duration_since(std::time::SystemTime::now())
                    .unwrap_or(Duration::ZERO),
                instant_acme::RetryAfter::Absent | instant_acme::RetryAfter::Malformed => {
                    let delay = fallback;
                    fallback = fallback.checked_mul(2).ok_or("order backoff overflow")?;
                    delay
                }
                instant_acme::RetryAfter::Unrepresentable => {
                    return Err("unrepresentable Retry-After".into());
                }
            };
            let next = tokio::time::Instant::now()
                .checked_add(delay)
                .ok_or("unrepresentable order deadline")?;
            let retry_after = self.slot().http.retry_after.load(Ordering::Relaxed);
            self.slot_mut().journal.next_attempt = now()
                .checked_add(delay.as_secs())
                .and_then(|at| at.checked_add(u64::from(delay.subsec_nanos() != 0)))
                .ok_or("unrepresentable persisted order deadline")?
                .max(retry_after);
            self.persist()?;
            if next > self.deadline {
                self.phase = "order-deferred";
                return Err("order wait exceeds operation deadline".into());
            }
            tokio::time::sleep_until(next).await;
            order.refresh().await?;
        }
        Ok(order.state().status)
    }

    fn certificate_id(&self) -> Option<CertificateIdentifier<'static>> {
        let bundle = self.current(now())?;
        let cert = boring::x509::X509::stack_from_pem(&bundle.material().chain_pem)
            .ok()?
            .into_iter()
            .next()?;
        let der = CertificateDer::from(cert.to_der().ok()?);
        CertificateIdentifier::try_from(&der)
            .ok()
            .map(|id| id.into_owned())
    }

    async fn update_ari(&mut self) {
        self.slot_mut().journal.ari_check_at = now().saturating_add(3600);
        let Some(id) = self.certificate_id() else {
            return;
        };
        let Some(account) = self.slot().account.as_ref() else {
            return;
        };
        let previous_wait = self.slot().http.retry_after.swap(0, Ordering::Relaxed);
        let result = account.renewal_info(&id).await;
        let ari_wait = self
            .slot()
            .http
            .retry_after
            .swap(previous_wait, Ordering::Relaxed);
        let (info, check_after) = match result {
            Ok(info) => info,
            Err(_) => {
                // The local retry interval never overrides a remote not-before hint,
                // including one on an unsuccessful ARI response.
                self.slot_mut().journal.ari_check_at =
                    self.slot().journal.ari_check_at.max(ari_wait);
                return;
            }
        };
        // ARI is independent of order waits and certificate renew_at. A remote
        // delay can exceed the local recheck cadence without postponing renewal.
        let local = now().saturating_add(60);
        let Some(remote) = now().checked_add(check_after.as_secs()) else {
            return; // retain bounded local fallback; never persist a saturated date
        };
        self.slot_mut().journal.ari_check_at = local.max(remote).max(ari_wait);
        let (Ok(start), Ok(end)) = (
            u64::try_from(info.suggested_window.start.unix_timestamp()),
            u64::try_from(info.suggested_window.end.unix_timestamp()),
        ) else {
            return;
        };
        let Some(bundle) = self.current(now()) else {
            return;
        };
        let lifetime = bundle.lifetime();
        let safety = ((lifetime.not_after - lifetime.not_before) / 10).clamp(1, 86400);
        let end = end.min(lifetime.not_after.saturating_sub(safety));
        if end <= start {
            return;
        }
        let window = (start, end);
        if self.slot().journal.ari_window != Some(window) {
            let Ok(offset) = random_below(end - start) else {
                return;
            };
            self.slot_mut().journal.ari_selected = Some(start + offset);
            self.slot_mut().journal.ari_window = Some(window);
        }
        if let Some(selected) = self.slot().journal.ari_selected {
            self.slot_mut().journal.renew_at = selected;
        }
    }
}
