//! Safe Rust interface to server-side hot-path assembly kernels and
//! auto-zeroizing QUIC Retry token cryptography.
//!
//! All memory-safety invariants (exact length bounds, SysV ABI preservation,
//! XMM zero scrubbing, hardware 128-bit overflow safety, and Drop zeroization)
//! are verified in `core/asm/src/memory_safety.rs`.

use crate::auth::{KeyedHmac, ct_eq_32};
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use crate::x86_64;
use core::fmt::Write as _;
use std::net::SocketAddr;

pub const RATE_BURST: usize = 16 * 1024;
pub const RATE_UNIT: u64 = 1_000_000_000;
pub const RATE_MAX_CREDIT: u64 = (RATE_BURST as u64) * RATE_UNIT;

/// Exact ABI layout for `moon_server_rate_try_reserve` / `moon_server_rate_refund`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateBucketState {
    pub credit: u64,
    pub updated_ns: u64,
}

impl RateBucketState {
    #[inline]
    pub const fn new(initial_ns: u64) -> Self {
        Self {
            credit: RATE_MAX_CREDIT,
            updated_ns: initial_ns,
        }
    }
}

/// Exact ABI layout populated by `moon_server_rate_try_reserve`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateReserveOut {
    pub granted: u64,
    pub wait_ns: u64,
}

const _: () = {
    assert!(core::mem::size_of::<RateBucketState>() == 16);
    assert!(core::mem::offset_of!(RateBucketState, credit) == 0);
    assert!(core::mem::offset_of!(RateBucketState, updated_ns) == 8);

    assert!(core::mem::size_of::<RateReserveOut>() == 16);
    assert!(core::mem::offset_of!(RateReserveOut, granted) == 0);
    assert!(core::mem::offset_of!(RateReserveOut, wait_ns) == 8);
};

/// CGI-normalized header comparison (`a.to_ascii_lowercase() == b || (a == '_' && b == '-')`).
#[inline]
pub fn normalized_header_eq(name: &str, field: &str) -> bool {
    if name.len() != field.len() {
        return false;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: both slices have equal length `name.len()`; assembly never reads
        // past `len` and never dereferences when `len == 0`.
        unsafe {
            x86_64::moon_server_normalized_header_eq(
                name.as_ptr(),
                field.as_ptr(),
                name.len() as u64,
            ) == 1
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        normalized_header_eq_fallback(name, field)
    }
}

/// Returns `true` iff `name` matches any proxy metadata / mona negotiation header
/// under CGI normalization (`core/src/ingress.rs::PROXY_HEADERS`).
#[inline]
pub fn is_proxy_header(name: &str) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `name` has `name.len()` readable bytes; O(1) length reject
        // avoids reading memory for non-matching lengths.
        unsafe { x86_64::moon_server_is_proxy_header(name.as_ptr(), name.len() as u64) == 1 }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        is_proxy_header_fallback(name)
    }
}

/// Returns `true` if `bytes` contains any ASCII uppercase character (`'A'..='Z'`).
/// Used on the HTTP/3 header validation hot path.
#[inline]
pub fn has_ascii_upper(bytes: &[u8]) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `bytes` has `bytes.len()` readable bytes; strictly bounded.
        unsafe { x86_64::moon_server_has_ascii_upper(bytes.as_ptr(), bytes.len() as u64) == 1 }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        has_ascii_upper_fallback(bytes)
    }
}

/// Returns `true` iff `token` is a non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn valid_http_token(token: &str) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `token` has `token.len()` readable bytes; strictly bounded.
        unsafe { x86_64::moon_server_valid_http_token(token.as_ptr(), token.len() as u64) == 1 }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        valid_http_token_fallback(token)
    }
}

/// Attempts to reserve wire-byte credit from a directional token bucket.
/// Returns `Ok(reserved_bytes)` if credit is available, or `Err(wait_ns)` if
/// the caller should pace/wait for `wait_ns` nanoseconds.
#[inline]
pub fn rate_try_reserve(
    bucket: &mut RateBucketState,
    rate_bps: u64,
    now_ns: u64,
    wanted: usize,
    exact: bool,
) -> Result<usize, u64> {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        let mut out = RateReserveOut::default();
        // SAFETY: `bucket` and `out` are valid mutable `#[repr(C)]` references.
        let rc = unsafe {
            x86_64::moon_server_rate_try_reserve(
                bucket as *mut RateBucketState,
                rate_bps,
                now_ns,
                wanted as u64,
                u8::from(exact),
                &mut out as *mut RateReserveOut,
            )
        };
        if rc == 1 {
            Ok(out.granted as usize)
        } else {
            Err(out.wait_ns)
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        rate_try_reserve_fallback(bucket, rate_bps, now_ns, wanted, exact)
    }
}

/// Refunds unused reserved bytes back into the token bucket (capped at `RATE_MAX_CREDIT`).
#[inline]
pub fn rate_refund(bucket: &mut RateBucketState, bytes: usize) {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `bucket` is a valid mutable `RateBucketState`.
        unsafe { x86_64::moon_server_rate_refund(bucket as *mut RateBucketState, bytes as u64) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        rate_refund_fallback(bucket, bytes);
    }
}

/// Auto-zeroizing QUIC Retry token key backed by precomputed assembly `KeyedHmac`
/// (SHA-NI / BMI2) and constant-time SSE2 MAC comparison.
///
/// Key material is wiped via `moon_auth_zeroize` on `Drop`, and token minting /
/// validation avoids intermediate `Vec` and `SocketAddr::to_string()` heap
/// allocations by formatting the peer address into a bounded stack buffer.
pub struct RetryTokenKey {
    hmac: KeyedHmac,
}

impl core::fmt::Debug for RetryTokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RetryTokenKey(<redacted>)")
    }
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> core::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

impl RetryTokenKey {
    /// Creates a precomputed retry token key from a 32-byte secret.
    pub fn from_key32(key: &[u8; 32]) -> Self {
        Self {
            hmac: KeyedHmac::from_key32(key),
        }
    }

    /// Mints a MACed, address/CID-bound, timestamped QUIC Retry token.
    /// Wire format: `[now_be:8][orig_len:1][original][server][hmac_sha256:32]`.
    pub fn mint(&self, now_secs: u64, from: SocketAddr, original: &[u8], server: &[u8]) -> Vec<u8> {
        let mut addr_buf = StackBuf::<64>::new();
        let _ = write!(&mut addr_buf, "{from}");

        let body_len = 9 + original.len() + server.len();
        let mut token = Vec::with_capacity(body_len + 32);
        token.extend_from_slice(&now_secs.to_be_bytes());
        token.push(original.len() as u8);
        token.extend_from_slice(original);
        token.extend_from_slice(server);

        let tag = self.hmac.mac_chunks(&[&token, addr_buf.as_slice()]);
        token.extend_from_slice(&tag);
        token
    }

    /// Validates expiry (<= 60s), CID lengths, server CID binding, and
    /// constant-time HMAC-SHA256 tag. Returns the original client DCID on success.
    pub fn validate(
        &self,
        now_secs: u64,
        from: SocketAddr,
        server: &[u8],
        max_conn_id_len: usize,
        token: &[u8],
    ) -> Option<Vec<u8>> {
        if token.len() < 62 || server.len() != max_conn_id_len {
            return None;
        }
        let time = u64::from_be_bytes(token[..8].try_into().ok()?);
        if time > now_secs || now_secs - time > 60 {
            return None;
        }
        let len = usize::from(token[8]);
        if len == 0 || len > max_conn_id_len || token.len() != 9 + len + server.len() + 32 {
            return None;
        }
        let split = token.len() - 32;
        let mut addr_buf = StackBuf::<64>::new();
        let _ = write!(&mut addr_buf, "{from}");
        let expected = self
            .hmac
            .mac_chunks(&[&token[..split], addr_buf.as_slice()]);
        let actual: &[u8; 32] = token[split..].try_into().ok()?;
        if !ct_eq_32(&expected, actual) || &token[9 + len..split] != server {
            return None;
        }
        Some(token[9..9 + len].to_vec())
    }
}

// ---------------------------------------------------------------------------
// Portable Rust reference implementations (cross-checked in memory_safety.rs).

#[allow(dead_code)]
pub(crate) const PROXY_HEADERS_REF: &[&str] = &[
    "proxy",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-connection",
    "padding",
    "fastopen",
    "padding-type-request",
    "padding-type-reply",
];

#[allow(dead_code)]
pub(crate) fn normalized_header_eq_fallback(name: &str, field: &str) -> bool {
    name.len() == field.len()
        && name
            .bytes()
            .zip(field.bytes())
            .all(|(a, b)| a.to_ascii_lowercase() == b || (a == b'_' && b == b'-'))
}

#[allow(dead_code)]
pub(crate) fn is_proxy_header_fallback(name: &str) -> bool {
    PROXY_HEADERS_REF
        .iter()
        .any(|field| normalized_header_eq_fallback(name, field))
}

#[allow(dead_code)]
pub(crate) fn has_ascii_upper_fallback(bytes: &[u8]) -> bool {
    bytes.iter().any(u8::is_ascii_uppercase)
}

#[allow(dead_code)]
pub(crate) fn valid_http_token_fallback(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[allow(dead_code)]
pub(crate) fn rate_try_reserve_fallback(
    bucket: &mut RateBucketState,
    rate_bps: u64,
    now_ns: u64,
    wanted: usize,
    exact: bool,
) -> Result<usize, u64> {
    if rate_bps == 0 || wanted > RATE_BURST {
        return Err(RATE_UNIT);
    }
    let elapsed = now_ns.saturating_sub(bucket.updated_ns);
    bucket.credit = (u128::from(bucket.credit)
        .saturating_add(u128::from(elapsed).saturating_mul(u128::from(rate_bps))))
    .min(u128::from(RATE_MAX_CREDIT)) as u64;
    bucket.updated_ns = bucket.updated_ns.max(now_ns);

    let needed_bytes = if exact {
        wanted
    } else {
        wanted.min(rate_bps.div_ceil(100).clamp(1, RATE_BURST as u64) as usize)
    };
    let needed = (needed_bytes as u64) * RATE_UNIT;
    if bucket.credit < needed {
        let nanos = u128::from(needed - bucket.credit).div_ceil(u128::from(rate_bps));
        return Err(nanos.min(u128::from(u64::MAX)) as u64);
    }
    let reserved = if exact {
        wanted
    } else {
        wanted.min((bucket.credit / RATE_UNIT) as usize)
    };
    bucket.credit -= (reserved as u64) * RATE_UNIT;
    Ok(reserved)
}

#[allow(dead_code)]
pub(crate) fn rate_refund_fallback(bucket: &mut RateBucketState, bytes: usize) {
    let added = u128::from(bytes as u64).saturating_mul(u128::from(RATE_UNIT));
    bucket.credit = u128::from(bucket.credit)
        .saturating_add(added)
        .min(u128::from(RATE_MAX_CREDIT)) as u64;
}
