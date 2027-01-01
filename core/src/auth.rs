//! mona per-stream authentication for the Rupin profile: standard HMAC-SHA256
//! bound to the TLS exporter and HTTP stream. No bearer passwords, clock
//! window, nonce cache, or connection-wide login.
//!
//! Naming: the project is Moon-naive, the protocol is mona, and the profile
//! formerly called "revision 4" is Rupin. The byte strings below are
//! protocol-visible cryptographic domain separators of the Rupin profile and
//! intentionally keep their historical spelling (`moon-naive`, `v4`). Renaming
//! them would be an incompatible wire change, not a cosmetic one.
use crate::codec::{Mode, Offer};
use moon_naive_auth_asm::{KeySet, Sha256, ct_eq_32, format_header, parse_header, zeroize};

/// Human-readable protocol name. Not transmitted.
pub const PROTOCOL: &str = "mona";
/// Human-readable protocol profile name. Not transmitted; the profile is
/// identified on the wire by the exact labels below.
pub const PROFILE: &str = "Rupin";
/// Authorization scheme token (ASCII case-insensitive on receipt).
pub const SCHEME: &str = "moon-naive";
pub const EXPORTER_LABEL: &str = "EXPORTER-moon-naive-v4";
const DOMAIN: &[u8] = b"moon-naive/v4/request\0";
const KEY_DOMAIN: &[u8] = b"moon-naive/v4/key\0";
const RESPONSE_DOMAIN: &[u8] = b"moon-naive/v4/response/200\0";

/// Reports the active runtime-dispatched authentication cryptographic backend.
pub fn backend_name() -> &'static str {
    moon_naive_auth_asm::backend_name()
}

/// Only transport adapters can supply the actual TLS exporter and stream ID.
/// Do not derive either value from untrusted HTTP headers.
#[derive(Clone, Copy)]
pub struct Binding {
    pub exporter: [u8; 32],
    pub stream_id: u64,
}

pub struct Context<'a> {
    pub binding: &'a Binding,
    pub method: &'a str,
    pub authority: &'a str,
    pub scheme: Option<&'a str>,
    pub path: Option<&'a str>,
    pub protocol: Option<&'a str>,
}

/// High-entropy shared secrets only; SHA256 is not a password-hardening KDF.
/// No Debug implementation: neither keys nor credentials enter logs.
/// Precomputed midstates are explicitly zeroized on drop.
pub struct Credentials {
    // Precomputed keyed inner/outer SHA-256 midstates in both per-user and
    // 8-way AVX2 SoA layout; avoids rehashing ipad/opad on every stream.
    keys: KeySet,
}
impl Credentials {
    pub fn new(users: &[(&str, &str)]) -> Result<Self, &'static str> {
        if users.is_empty() || users.len() > 256 {
            return Err("1..256 users required");
        }
        let mut derived: Vec<[u8; 32]> = Vec::with_capacity(users.len());
        for (user, pass) in users {
            if user.is_empty()
                || user.contains(':')
                || user.chars().any(char::is_control)
                || pass.len() < 16
                || pass.chars().any(char::is_control)
                || user.len() + pass.len() > 2048
            {
                for key in &mut derived {
                    zeroize(key);
                }
                return Err(
                    "invalid credentials; use a high-entropy password of at least 16 bytes",
                );
            }
            let mut hash = Sha256::new();
            hash.update(KEY_DOMAIN);
            hash.update(user.as_bytes());
            hash.update(b":");
            hash.update(pass.as_bytes());
            derived.push(hash.finalize());
        }
        let keys = KeySet::from_keys(&derived);
        for key in &mut derived {
            zeroize(key);
        }
        Ok(Self { keys })
    }
    /// Duplicates/malformed negotiation fail before any dial. All keys are checked
    /// in constant time without early exit.
    pub fn authenticate(&self, headers: &[&str], context: &Context<'_>) -> Option<(usize, Offer)> {
        if headers.len() != 1 {
            return None;
        }
        let (bits, mut incoming) = parse_header(headers[0].as_bytes())?;
        let offer = Offer::from_bits(bits).ok()?;
        let mut digest = transcript(context, DOMAIN, offer.bits(), 0);
        let matched = self.keys.authenticate_ct(&digest, &incoming);
        zeroize(&mut digest);
        zeroize(&mut incoming);
        matched.map(|index| (index, offer))
    }
    pub fn principal(&self, headers: &[&str], context: &Context<'_>) -> Option<usize> {
        self.authenticate(headers, context).map(|(user, _)| user)
    }
    /// Minimal finite-16 offer. Advanced clients explicitly offer additional modes.
    pub fn authorization(&self, principal: usize, context: &Context<'_>) -> Option<String> {
        self.authorization_with(principal, context, Offer::default())
    }
    /// Never-index the entire field in HPACK/QPACK. Recompute for every stream.
    pub fn authorization_with(
        &self,
        principal: usize,
        context: &Context<'_>,
        offer: Offer,
    ) -> Option<String> {
        let mut digest = transcript(context, DOMAIN, offer.bits(), 0);
        let mut mac = self.keys.proof(principal, &digest)?;
        zeroize(&mut digest);
        let out = header(offer.bits(), &mac);
        zeroize(&mut mac);
        Some(out)
    }
    pub fn confirmation(&self, principal: usize, context: &Context<'_>) -> Option<String> {
        self.confirmation_with(principal, context, Offer::default(), Mode::default())
    }
    pub fn confirmation_with(
        &self,
        principal: usize,
        context: &Context<'_>,
        offer: Offer,
        mode: Mode,
    ) -> Option<String> {
        if !offer.accepts(mode) {
            return None;
        }
        let mut digest = transcript(context, RESPONSE_DOMAIN, offer.bits(), mode.bits());
        let mut mac = self.keys.proof(principal, &digest)?;
        zeroize(&mut digest);
        let out = header(mode.bits(), &mac);
        zeroize(&mut mac);
        Some(out)
    }
    /// Verification returns the authenticated selection. Do not initialize the
    /// codec or send target payload until 200 plus this unique field is checked.
    pub fn verify_selection(
        &self,
        principal: usize,
        context: &Context<'_>,
        offer: Offer,
        response: &str,
    ) -> Option<Mode> {
        let (bits, mut incoming) = parse_header(response.as_bytes())?;
        let mode = Mode::from_bits(bits).ok()?;
        if !offer.accepts(mode) {
            zeroize(&mut incoming);
            return None;
        }
        let mut digest = transcript(context, RESPONSE_DOMAIN, offer.bits(), bits);
        let Some(mut expected) = self.keys.proof(principal, &digest) else {
            zeroize(&mut digest);
            zeroize(&mut incoming);
            return None;
        };
        let eq = ct_eq_32(&incoming, &expected);
        zeroize(&mut digest);
        zeroize(&mut incoming);
        zeroize(&mut expected);
        eq.then_some(mode)
    }
    pub fn verify_confirmation(
        &self,
        principal: usize,
        context: &Context<'_>,
        response: &str,
    ) -> bool {
        self.verify_selection(principal, context, Offer::default(), response)
            .is_some()
    }
}
// Exactly one String allocation for the 58-byte ASCII wire field; encoding
// runs in registers without cache-timing lookup tables.
fn header(bits: u8, mac: &[u8; 32]) -> String {
    let bytes = format_header(bits, mac);
    String::from_utf8(bytes.to_vec()).expect("format_header emits pure ASCII")
}
// Hash the bounded request once, not once per configured user. This avoids
// multiplying attacker-controlled header hashing by the 256-user limit.
fn transcript(context: &Context<'_>, domain: &[u8], offer: u8, selected: u8) -> [u8; 32] {
    let mut mac = Sha256::new();
    mac.update(domain);
    mac.update(&context.binding.exporter);
    mac.update(&context.binding.stream_id.to_be_bytes());
    mac.update(&[offer, selected]);
    // Fixed field order and length prefixes distinguish absent/empty fields.
    for field in [
        Some(context.method),
        Some(context.authority),
        context.scheme,
        context.path,
        context.protocol,
    ] {
        if let Some(field) = field {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        } else {
            mac.update(&u64::MAX.to_be_bytes());
        }
    }
    mac.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proofs_bind_connection_stream_and_every_target_field() {
        let c = Credentials::new(&[("user", "a-long-test-secret-123")]).unwrap();
        let mut binding = Binding {
            exporter: [7; 32],
            stream_id: 1,
        };
        fn context(binding: &Binding) -> Context<'_> {
            Context {
                binding,
                method: "CONNECT",
                authority: "example.org:443",
                scheme: None,
                path: None,
                protocol: None,
            }
        }
        let h = c.authorization(0, &context(&binding)).unwrap();
        assert_eq!(c.principal(&[&h], &context(&binding)), Some(0));
        assert!(c.principal(&[&h, &h], &context(&binding)).is_none());
        let old_scheme = h.replacen("moon-naive", "Moon2", 1);
        assert!(c.principal(&[&old_scheme], &context(&binding)).is_none());
        assert!(
            c.principal(&["Basic dXNlcjpwYXNz"], &context(&binding))
                .is_none()
        );
        for index in 0..5 {
            let mut ctx = context(&binding);
            match index {
                0 => ctx.method = "GET",
                1 => ctx.authority = "other.org:443",
                2 => ctx.scheme = Some("https"),
                3 => ctx.path = Some(""),
                _ => ctx.protocol = Some("websocket"),
            };
            assert!(c.principal(&[&h], &ctx).is_none());
        }
        binding.stream_id = 3;
        assert!(c.principal(&[&h], &context(&binding)).is_none());
        binding.stream_id = 1;
        binding.exporter[0] ^= 1;
        assert!(c.principal(&[&h], &context(&binding)).is_none());
    }
    #[test]
    fn independent_python_hmac_vector_and_invalid_encoding() {
        let c = Credentials::new(&[("user", "a-long-test-secret-123")]).unwrap();
        let binding = Binding {
            exporter: [7; 32],
            stream_id: 1,
        };
        let ctx = Context {
            binding: &binding,
            method: "CONNECT",
            authority: "example.org:443",
            scheme: None,
            path: None,
            protocol: None,
        };
        assert_eq!(
            c.authorization(0, &ctx).unwrap(),
            "moon-naive 02.YftXdcdBhhTG4d0NZDsNy2POlBei72LjxfB2Hz4yjHo="
        );
        for h in [
            "moon-naive invalid",
            "moon-naive AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA?",
            "moon-naive AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(c.principal(&[h], &ctx).is_none());
        }
    }
}

#[cfg(test)]
mod negotiation_tests {
    use super::*;
    #[test]
    fn offers_and_selections_are_authenticated_with_no_extra_headers() {
        let credentials = Credentials::new(&[("user", "a-long-test-secret-123")]).unwrap();
        let binding = Binding {
            exporter: [7; 32],
            stream_id: 1,
        };
        let context = Context {
            binding: &binding,
            method: "CONNECT",
            authority: "example.org:443",
            scheme: None,
            path: None,
            protocol: None,
        };
        let offer = Offer::from_bits(7).unwrap();
        let request = credentials.authorization_with(0, &context, offer).unwrap();
        assert_eq!(request.len(), 58);
        assert_eq!(
            credentials.authenticate(&[&request], &context),
            Some((0, offer))
        );
        for replacement in ["03.", "0e.", "10.", "0F."] {
            assert!(
                credentials
                    .authenticate(&[&request.replacen("07.", replacement, 1)], &context)
                    .is_none()
            );
        }
        for mode in [
            Mode::from_bits(1).unwrap(),
            Mode::from_bits(6).unwrap(),
            Mode::from_bits(5).unwrap(),
        ] {
            let response = credentials
                .confirmation_with(0, &context, offer, mode)
                .unwrap();
            assert_eq!(response.len(), 58);
            assert_eq!(
                credentials.verify_selection(0, &context, offer, &response),
                Some(mode)
            );
            assert!(
                credentials
                    .verify_selection(0, &context, Offer::from_bits(3).unwrap(), &response)
                    .is_none()
            );
            let changed = response.replacen(&format!("{:02x}.", mode.bits()), "02.", 1);
            assert!(
                credentials
                    .verify_selection(0, &context, offer, &changed)
                    .is_none()
            );
        }
        assert!(
            credentials
                .verify_selection(0, &context, offer, &request)
                .is_none()
        );
        assert_eq!(
            credentials.confirmation(0, &context).unwrap(),
            "moon-naive 02.O6elSJUO7ItPoK1s8VN3H92MoK44fnWi3kSV2Pf4NGU="
        );
    }
}
