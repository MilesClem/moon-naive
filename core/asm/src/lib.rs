//! Unified isolated x86_64 assembly crate (`moon-naive-asm`) for all
//! pure-memory, non-network hot paths of Moon-naive:
//!
//! - [`auth`]: SHA-256 (SHA-NI / BMI2 / scalar), AVX2 8-way multi-buffer
//!   HMAC-SHA256, SSE2 branchless constant-time equality, SSSE3 register-only
//!   58-byte header codec, and explicit zeroization.
//! - [`codec`]: mona/Rupin record framing state machine (padding budget,
//!   header/frame encoding, zero-copy streaming `decode_slice`).
//! - [`policy`]: ASCII DNS label validation, AVX2/scalar 14-range IPv4 CIDR
//!   filter, IPv6 public unicast filter, and lock-free atomic budget primitives.
//! - [`server`]: SSE2 CGI-normalized proxy header filter, HTTP/3 uppercase
//!   header scanner, RFC 9110 token validator, hardware 128-bit token-bucket
//!   pacing math, and auto-zeroizing QUIC Retry token crypto.
//!
//! All `unsafe` assembly calls are isolated inside this single crate so
//! `moon-naive-core`, `moon-naive`, and `moon-naive-client` stay at
//! `unsafe_code = "forbid"`.

pub mod auth;
pub mod codec;
pub mod policy;
pub mod server;

#[allow(dead_code)]
mod fallback;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod x86_64;

#[cfg(test)]
mod memory_safety;

use std::sync::OnceLock;

/// Active runtime-selected backend determined once via CPUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    ShaNiAvx2,
    ShaNiSsse3,
    Avx2Bmi2,
    Avx2,
    Bmi2Ssse3,
    Ssse3,
    ScalarAsm,
    PortableFallback,
}

impl Backend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShaNiAvx2 => "x86_64-asm(sha-ni+avx2)",
            Self::ShaNiSsse3 => "x86_64-asm(sha-ni+ssse3)",
            Self::Avx2Bmi2 => "x86_64-asm(avx2+bmi2+ssse3)",
            Self::Avx2 => "x86_64-asm(avx2+ssse3)",
            Self::Bmi2Ssse3 => "x86_64-asm(bmi2+ssse3)",
            Self::Ssse3 => "x86_64-asm(scalar+ssse3)",
            Self::ScalarAsm => "x86_64-asm(scalar+sse2)",
            Self::PortableFallback => "rust-portable",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Features {
    pub(crate) backend: Backend,
    pub(crate) has_shani: bool,
    pub(crate) has_avx2: bool,
    pub(crate) has_bmi2: bool,
    pub(crate) has_ssse3: bool,
}

fn detect_features() -> Features {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        let has_ssse3 = std::arch::is_x86_feature_detected!("ssse3");
        let has_sse41 = std::arch::is_x86_feature_detected!("sse4.1");
        let has_shani = has_ssse3 && has_sse41 && std::arch::is_x86_feature_detected!("sha");
        let has_avx2 = has_ssse3 && std::arch::is_x86_feature_detected!("avx2");
        let has_bmi2 = std::arch::is_x86_feature_detected!("bmi2");
        let backend = match (has_shani, has_avx2, has_bmi2, has_ssse3) {
            (true, true, _, _) => Backend::ShaNiAvx2,
            (true, false, _, _) => Backend::ShaNiSsse3,
            (false, true, true, _) => Backend::Avx2Bmi2,
            (false, true, false, _) => Backend::Avx2,
            (false, false, true, true) => Backend::Bmi2Ssse3,
            (false, false, _, true) => Backend::Ssse3,
            _ => Backend::ScalarAsm,
        };
        Features {
            backend,
            has_shani,
            has_avx2,
            has_bmi2,
            has_ssse3,
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        Features {
            backend: Backend::PortableFallback,
            has_shani: false,
            has_avx2: false,
            has_bmi2: false,
            has_ssse3: false,
        }
    }
}

static FEATURES: OnceLock<Features> = OnceLock::new();

#[inline]
pub(crate) fn features() -> Features {
    *FEATURES.get_or_init(detect_features)
}

/// Returns the active runtime-dispatched assembly backend.
pub fn active_backend() -> Backend {
    features().backend
}

/// Returns a human-readable identifier for operator diagnostics.
pub fn backend_name() -> &'static str {
    active_backend().as_str()
}
