use std::net::{IpAddr, Ipv6Addr};

pub fn valid_dns_name(s: &str) -> bool {
    moon_naive_asm::policy::valid_dns_name(s)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub host: String,
    pub port: u16,
}
impl Authority {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s.bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"/@?#\\".contains(&b))
        {
            return Err("invalid CONNECT authority");
        }
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            let (host, port) = rest
                .split_once("]:")
                .ok_or("invalid bracketed IPv6 authority")?;
            host.parse::<Ipv6Addr>()
                .map_err(|_| "invalid IPv6 address")?;
            (host, port)
        } else {
            let (host, port) = s.rsplit_once(':').ok_or("explicit port required")?;
            if !valid_dns_name(host) {
                return Err("invalid host");
            }
            (host, port)
        };
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port");
        }
        let port: u16 = port.parse().map_err(|_| "invalid port")?;
        if port == 0 {
            return Err("port zero is forbidden");
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

/// Conservative starting policy, plus explicit local/listener addresses.
/// The dialer must apply this to *every resolved candidate*, then dial that IP.
/// Special routing/NAT64 still requires deployment-specific egress rules.
pub fn allows_ip(ip: IpAddr, own_addresses: &[IpAddr]) -> bool {
    let normalize = |i: IpAddr| match i {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(i),
        _ => i,
    };
    let ip = normalize(ip);
    if own_addresses.iter().any(|i| normalize(*i) == ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v) => moon_naive_asm::policy::ipv4_is_public(u32::from(v)),
        IpAddr::V6(v) => {
            let s = v.segments();
            moon_naive_asm::policy::ipv6_is_public(s[0], s[1])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_bracketed_ipv6_and_rejects_ambiguity() {
        assert_eq!(Authority::parse("[2606:4700::1111]:443").unwrap().port, 443);
        assert_eq!(
            Authority::parse("Example.COM:22").unwrap().host,
            "example.com"
        );
        for s in [
            "host",
            "host:0",
            "host:65536",
            "host:+80",
            "u@host:80",
            "host:80/a",
            "host:80\r\n",
            "::1:80",
            "[fe80::1%eth0]:80",
        ] {
            assert!(Authority::parse(s).is_err(), "{s:?}");
        }
    }
    #[test]
    fn acl_blocks_private_metadata_mapped_and_self() {
        for s in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "100.64.1.1",
            "192.88.99.0",
            "192.88.99.1",
            "192.88.99.255",
            "::ffff:192.88.99.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::7f00:1",
        ] {
            assert!(!allows_ip(s.parse().unwrap(), &[]), "{s}");
        }
        for s in [
            "1.1.1.1",
            "192.88.98.255",
            "192.88.100.0",
            "2606:4700::1111",
        ] {
            assert!(allows_ip(s.parse().unwrap(), &[]));
        }
        assert!(!allows_ip(
            "1.1.1.1".parse().unwrap(),
            &["::ffff:1.1.1.1".parse().unwrap()]
        ));
    }
}

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Compose separate pools for global, user and connection budgets.
/// Dropping earlier permits rolls back partially acquired admission.
#[derive(Clone)]
pub struct Budget {
    shared: Arc<Inner>,
}
struct Inner {
    active: AtomicUsize,
    maximum: usize,
    parent: Option<Budget>,
}
pub struct Permit {
    shared: Arc<Inner>,
    _parent: Option<Box<Permit>>,
}
impl Budget {
    pub fn new(maximum: usize) -> Result<Self, &'static str> {
        if maximum == 0 {
            return Err("zero budget");
        }
        Ok(Self {
            shared: Arc::new(Inner {
                active: AtomicUsize::new(0),
                maximum,
                parent: None,
            }),
        })
    }
    /// Every child admission also owns a parent permit. Sibling saturation is
    /// independent until the common ancestor reaches its safety ceiling.
    pub fn child(&self, maximum: usize) -> Result<Self, &'static str> {
        let mut child = Self::new(maximum)?;
        Arc::get_mut(&mut child.shared).unwrap().parent = Some(self.clone());
        Ok(child)
    }
    pub fn acquire(&self) -> Option<Permit> {
        if !moon_naive_asm::policy::budget_try_acquire(&self.shared.active, self.shared.maximum) {
            return None;
        }
        let mut permit = Permit {
            shared: self.shared.clone(),
            _parent: None,
        };
        if let Some(parent) = &self.shared.parent {
            // Failure drops the local permit too; no partially
            // acquired endpoint credit survives admission failure.
            permit._parent = Some(Box::new(parent.acquire()?));
        }
        Some(permit)
    }
    pub fn active(&self) -> usize {
        self.shared.active.load(Ordering::Acquire)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        moon_naive_asm::policy::budget_release(&self.shared.active);
    }
}
#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn child_isolation_global_ceiling_and_failure_rollback() {
        let global = Budget::new(2).unwrap();
        let a = global.child(1).unwrap();
        let b = global.child(2).unwrap();
        let pa = a.acquire().unwrap();
        assert!(a.acquire().is_none());
        assert_eq!(global.active(), 1);
        let pb = b.acquire().unwrap();
        assert_eq!(global.active(), 2);
        assert!(b.acquire().is_none());
        assert_eq!(b.active(), 1);
        drop(pa);
        let second_b = b.acquire().unwrap();
        assert_eq!(global.active(), 2);
        drop((pb, second_b));
        assert_eq!((global.active(), a.active(), b.active()), (0, 0, 0));
    }
    #[test]
    fn cancellation_and_exhaustion_release_permits() {
        let b = Budget::new(1).unwrap();
        let p = b.acquire().unwrap();
        assert!(b.acquire().is_none());
        drop(p);
        assert_eq!(b.active(), 0);
    }
    #[test]
    fn concurrent_budget_never_overcommits() {
        let b = Budget::new(4).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let b = b.clone();
                scope.spawn(move || {
                    for _ in 0..1000 {
                        if let Some(_p) = b.acquire() {
                            assert!(b.active() <= 4);
                            std::thread::yield_now();
                        }
                    }
                });
            }
        });
        assert_eq!(b.active(), 0);
    }
}
