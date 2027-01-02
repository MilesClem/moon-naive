//! Safe Rust interface to the x86_64 assembly policy primitives:
//! DNS label validation, AVX2/scalar 14-range IPv4 CIDR filter, IPv6 public
//! unicast filter, and lock-free atomic budget acquire/release.

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use crate::{features, x86_64};
use core::sync::atomic::AtomicUsize;

/// Validates an ASCII DNS name (1..=253 bytes, 1..=63-byte labels, alphanumeric
/// or interior hyphens only).
#[inline]
pub fn valid_dns_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `bytes` is valid for `bytes.len()` readable bytes (never dereferenced when empty).
        unsafe { x86_64::moon_policy_valid_dns_name(bytes.as_ptr(), bytes.len()) == 1 }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        valid_dns_name_fallback(bytes)
    }
}

/// Returns `true` if the IPv4 address (host-order `u32`, i.e., `u32::from(ipv4)`)
/// is outside all 14 reserved/private/special-use CIDR blocks.
#[inline]
pub fn ipv4_is_public(ip: u32) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        if features().has_avx2 {
            // SAFETY: CPUID verified AVX2; pure register/rodata computation.
            unsafe { x86_64::moon_policy_ipv4_is_public_avx2(ip) == 1 }
        } else {
            // SAFETY: baseline x86_64; pure register/rodata computation.
            unsafe { x86_64::moon_policy_ipv4_is_public_scalar(ip) == 1 }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        ipv4_is_public_fallback(ip)
    }
}

/// Returns `true` if the IPv6 address's first two 16-bit segments fall in
/// allowed global unicast space (`2000::/3`, excluding documentation/transition).
#[inline]
pub fn ipv6_is_public(seg0: u16, seg1: u16) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: pure register computation on baseline x86_64.
        unsafe { x86_64::moon_policy_ipv6_is_public(seg0, seg1) == 1 }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        ipv6_is_public_fallback(seg0, seg1)
    }
}

/// Atomically increments `active` iff `*active < maximum`.
#[inline]
pub fn budget_try_acquire(active: &AtomicUsize, maximum: usize) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `AtomicUsize` on 64-bit Linux has identical layout/alignment to `u64`
        // and `lock cmpxchg` provides full atomic read-modify-write semantics.
        const _: () = assert!(core::mem::size_of::<AtomicUsize>() == 8);
        unsafe {
            x86_64::moon_policy_budget_try_acquire(active as *const AtomicUsize, maximum) == 1
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        use core::sync::atomic::Ordering;
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= maximum {
                return false;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }
}

/// Atomically decrements `active` by 1.
#[inline]
pub fn budget_release(active: &AtomicUsize) {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `AtomicUsize` on 64-bit Linux is 8-byte aligned `u64`; `lock dec` is atomic.
        unsafe { x86_64::moon_policy_budget_release(active as *const AtomicUsize) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        active.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }
}

// ---------------------------------------------------------------------------
// Portable reference implementations for non-x86_64 and cross-checking tests.

#[allow(dead_code)]
pub(crate) fn valid_dns_name_fallback(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 253 {
        return false;
    }
    let Ok(s) = core::str::from_utf8(bytes) else {
        return false;
    };
    s.is_ascii()
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[allow(dead_code)]
pub(crate) fn ipv4_is_public_fallback(n: u32) -> bool {
    const BLOCKED: [(u32, u32); 14] = [
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc000_0200, 24),
        (0xc058_6300, 24),
        (0xc0a8_0000, 16),
        (0xc612_0000, 15),
        (0xc633_6400, 24),
        (0xcb00_7100, 24),
        (0xe000_0000, 3),
    ];
    !BLOCKED
        .iter()
        .any(|&(base, prefix)| (n >> (32 - prefix)) == (base >> (32 - prefix)))
}

#[allow(dead_code)]
pub(crate) fn ipv6_is_public_fallback(s0: u16, s1: u16) -> bool {
    s0 & 0xe000 == 0x2000
        && !(s0 == 0x2001 && (s1 < 0x0200 || s1 == 0x0db8))
        && s0 != 0x2002
        && !(s0 == 0x3fff && s1 < 0x1000)
}
