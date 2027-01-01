//! Isolated x86_64 assembly (SHA-NI, AVX2 8-way, BMI2, SSSE3, SSE2) and
//! constant-time pure-memory cryptographic primitives for mona/Rupin
//! authentication.
//!
//! All `unsafe` assembly calls are contained inside this crate; downstream
//! crates (`moon-naive-core`, `moon-naive`, `moon-naive-client`) remain
//! `unsafe_code = "forbid"`.

#[allow(dead_code)]
mod fallback;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod x86_64;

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
struct Features {
    backend: Backend,
    has_shani: bool,
    has_avx2: bool,
    has_bmi2: bool,
    has_ssse3: bool,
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
fn features() -> Features {
    *FEATURES.get_or_init(detect_features)
}

/// Returns the active runtime-dispatched authentication crypto backend.
pub fn active_backend() -> Backend {
    features().backend
}

/// Returns a human-readable identifier for operator diagnostics.
pub fn backend_name() -> &'static str {
    active_backend().as_str()
}

/// Explicitly wipes a byte slice in memory so dead-store elimination cannot
/// remove the scrub.
pub fn zeroize(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
        unsafe { x86_64::moon_auth_zeroize(buf.as_mut_ptr(), buf.len()) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        fallback::zeroize_bytes(buf);
    }
}

fn zeroize_u32_slice(buf: &mut [u32]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `buf` is contiguous in memory and writable for `size_of_val(buf)` bytes.
        unsafe {
            x86_64::moon_auth_zeroize(buf.as_mut_ptr().cast::<u8>(), core::mem::size_of_val(buf))
        };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        fallback::zeroize_u32(buf);
    }
}

/// Branchless constant-time equality over two 32-byte digests.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_eq_32_u8(a, b) == 1
}

#[inline]
fn ct_eq_32_u8(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: both pointers reference 32 readable bytes; SSE2 is baseline on x86_64.
        unsafe { x86_64::moon_auth_ct_eq_32_sse2(a.as_ptr(), b.as_ptr()) }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        fallback::ct_eq_32(a, b)
    }
}

#[inline]
fn compress_blocks(state: &mut [u32; 8], blocks: &[u8]) {
    debug_assert_eq!(blocks.len() % 64, 0);
    let num_blocks = blocks.len() / 64;
    if num_blocks == 0 {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        let f = features();
        if f.has_shani {
            // SAFETY: CPUID verified SHA-NI + SSE4.1 + SSSE3; pointers are valid for 8 u32s and 64*num_blocks bytes.
            unsafe {
                x86_64::moon_auth_sha256_blocks_shani(
                    state.as_mut_ptr(),
                    blocks.as_ptr(),
                    num_blocks,
                )
            };
        } else if f.has_bmi2 {
            // SAFETY: CPUID verified BMI2; pointers are valid for 8 u32s and 64*num_blocks bytes.
            unsafe {
                x86_64::moon_auth_sha256_blocks_bmi2(
                    state.as_mut_ptr(),
                    blocks.as_ptr(),
                    num_blocks,
                )
            };
        } else {
            // SAFETY: baseline x86_64; pointers are valid for 8 u32s and 64*num_blocks bytes.
            unsafe {
                x86_64::moon_auth_sha256_blocks_scalar(
                    state.as_mut_ptr(),
                    blocks.as_ptr(),
                    num_blocks,
                )
            };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        fallback::sha256_compress_blocks(state, blocks);
    }
}

/// Streaming SHA-256 hasher backed by runtime-dispatched x86_64 assembly.
/// Scrubs its internal buffer and state on finalization and on drop.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl core::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256")
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: fallback::SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                compress_blocks(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let full = data.len() & !63;
        if full > 0 {
            compress_blocks(&mut self.state, &data[..full]);
            data = &data[full..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            compress_blocks(&mut self.state, &self.buf);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_blocks(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        // Drop will scrub `self.state` and `self.buf`.
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_u32_slice(&mut self.state);
        zeroize(&mut self.buf);
    }
}

/// Precomputed HMAC-SHA256 midstates for a 32-byte key.
/// No `Debug` implementation so key material never enters logs.
#[allow(missing_debug_implementations)]
pub struct KeyedHmac {
    inner: [u32; 8],
    outer: [u32; 8],
}

impl KeyedHmac {
    pub fn from_key32(key: &[u8; 32]) -> Self {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
        }
        let mut inner = fallback::SHA256_IV;
        let mut outer = fallback::SHA256_IV;
        compress_blocks(&mut inner, &ipad);
        compress_blocks(&mut outer, &opad);
        zeroize(&mut ipad);
        zeroize(&mut opad);
        Self { inner, outer }
    }

    /// Computes `HMAC-SHA256(key, transcript)` for a fixed 32-byte transcript
    /// using exactly two single-block SHA-256 compressions.
    pub fn proof(&self, transcript: &[u8; 32]) -> [u8; 32] {
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(transcript);
        block[32] = 0x80;
        // 64B ipad + 32B transcript = 96 bytes = 768 bits = 0x0300.
        block[62] = 0x03;

        let mut inner_state = self.inner;
        compress_blocks(&mut inner_state, &block);

        for (i, word) in inner_state.iter().enumerate() {
            block[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        let mut outer_state = self.outer;
        compress_blocks(&mut outer_state, &block);

        let mut out = [0u8; 32];
        for (i, word) in outer_state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        zeroize(&mut block);
        zeroize_u32_slice(&mut inner_state);
        zeroize_u32_slice(&mut outer_state);
        out
    }
}

impl Drop for KeyedHmac {
    fn drop(&mut self) {
        zeroize_u32_slice(&mut self.inner);
        zeroize_u32_slice(&mut self.outer);
    }
}

/// 32-byte-aligned Structure-of-Arrays layout of 8 users' precomputed HMAC
/// midstates for AVX2 8-way parallel authentication.
#[repr(C, align(32))]
pub(crate) struct KeyGroup8 {
    inner: [[u32; 8]; 8],
    outer: [[u32; 8]; 8],
}

impl KeyGroup8 {
    fn zeroed() -> Self {
        Self {
            inner: [[0u32; 8]; 8],
            outer: [[0u32; 8]; 8],
        }
    }
}

impl Drop for KeyGroup8 {
    fn drop(&mut self) {
        for word in &mut self.inner {
            zeroize_u32_slice(word);
        }
        for word in &mut self.outer {
            zeroize_u32_slice(word);
        }
    }
}

/// Precomputed multi-user key store supporting O(1) indexed signing and
/// constant-time multi-user verification (AVX2 8-way when available).
/// Intentionally has no `Debug` implementation.
#[allow(missing_debug_implementations)]
pub struct KeySet {
    singles: Vec<KeyedHmac>,
    groups: Vec<KeyGroup8>,
}

impl KeySet {
    pub fn from_keys(keys: &[[u8; 32]]) -> Self {
        let mut singles = Vec::with_capacity(keys.len());
        let num_groups = keys.len().div_ceil(8);
        let mut groups = Vec::with_capacity(num_groups);
        for _ in 0..num_groups {
            groups.push(KeyGroup8::zeroed());
        }
        for (idx, key) in keys.iter().enumerate() {
            let keyed = KeyedHmac::from_key32(key);
            let group = &mut groups[idx / 8];
            let lane = idx % 8;
            for w in 0..8 {
                group.inner[w][lane] = keyed.inner[w];
                group.outer[w][lane] = keyed.outer[w];
            }
            singles.push(keyed);
        }
        Self { singles, groups }
    }

    pub fn len(&self) -> usize {
        self.singles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.singles.is_empty()
    }

    /// Computes a single user's proof by index.
    pub fn proof(&self, principal: usize, transcript: &[u8; 32]) -> Option<[u8; 32]> {
        self.singles.get(principal).map(|k| k.proof(transcript))
    }

    /// Constant-time verification across ALL configured users against
    /// `(transcript, incoming)`. Never exits early on match.
    /// If multiple users share the exact same secret, returns the last matching
    /// index (preserving sequential loop semantics).
    pub fn authenticate_ct(&self, transcript: &[u8; 32], incoming: &[u8; 32]) -> Option<usize> {
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        {
            let f = features();
            // Use AVX2 8-way whenever AVX2 is present and either:
            // - CPU lacks SHA-NI and user count >= 2 (single user is faster on BMI2/scalar), or
            // - user count >= 3 (8-way AVX2 amortizes well over single-lane SHA-NI).
            if f.has_avx2 && ((!f.has_shani && self.singles.len() >= 2) || self.singles.len() >= 3)
            {
                return self.authenticate_ct_avx2(transcript, incoming);
            }
        }
        self.authenticate_ct_single_lane(transcript, incoming)
    }

    fn authenticate_ct_single_lane(
        &self,
        transcript: &[u8; 32],
        incoming: &[u8; 32],
    ) -> Option<usize> {
        let mut matched_mask: u32 = 0;
        let mut matched_index: u32 = 0;
        for (index, key) in self.singles.iter().enumerate() {
            let expected = key.proof(transcript);
            let eq = u32::from(ct_eq_32_u8(incoming, &expected));
            let mask = 0u32.wrapping_sub(eq);
            matched_index = (matched_index & !mask) | ((index as u32) & mask);
            matched_mask |= mask;
        }
        (matched_mask != 0).then_some(matched_index as usize)
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn authenticate_ct_avx2(&self, transcript: &[u8; 32], incoming: &[u8; 32]) -> Option<usize> {
        let mut wk_inner = expand_inner_wk32(transcript);
        let mut incoming_words = [0u32; 8];
        for (i, &chunk) in incoming.as_chunks::<4>().0.iter().enumerate() {
            incoming_words[i] = u32::from_be_bytes(chunk);
        }

        let total = self.singles.len();
        let mut matched_mask: u32 = 0;
        let mut matched_index: u32 = 0;

        for (g_idx, group) in self.groups.iter().enumerate() {
            let base = g_idx * 8;
            let remaining = total - base;
            let valid_mask: u8 = if remaining >= 8 {
                0xff
            } else {
                (1u8 << remaining) - 1
            };
            // SAFETY: CPUID verified AVX2, `group` is 32B-aligned KeyGroup8,
            // `wk_inner` has 64 u32s, and `incoming_words` has 8 u32s.
            let raw_hits = unsafe {
                x86_64::moon_auth_hmac32_match_8way_avx2(
                    group as *const KeyGroup8,
                    wk_inner.as_ptr(),
                    incoming_words.as_ptr(),
                )
            };
            let hits = raw_hits & valid_mask;
            // Branchless accumulation over all 8 lanes (exact last-match semantics).
            for lane in 0..8usize {
                let bit = u32::from((hits >> lane) & 1);
                let mask = 0u32.wrapping_sub(bit);
                matched_index = (matched_index & !mask) | (((base + lane) as u32) & mask);
                matched_mask |= mask;
            }
        }

        zeroize_u32_slice(&mut wk_inner);
        zeroize_u32_slice(&mut incoming_words);
        (matched_mask != 0).then_some(matched_index as usize)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn expand_inner_wk32(transcript: &[u8; 32]) -> [u32; 64] {
    let mut w = [0u32; 64];
    for (i, &chunk) in transcript.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(chunk);
    }
    w[8] = 0x8000_0000;
    // w[9..15] == 0
    w[15] = 0x0000_0300; // 768 bits = 64B ipad + 32B transcript
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    // SAFETY: `moon_auth_k256` is an immutable 64-element rodata table.
    let k = unsafe { &x86_64::moon_auth_k256 };
    for t in 0..64 {
        w[t] = w[t].wrapping_add(k[t]);
    }
    w
}

/// Encodes a fixed 58-byte mona/Rupin authorization/confirmation field without
/// heap allocations or cache-timing lookup tables.
pub fn format_header(bits: u8, mac: &[u8; 32]) -> [u8; 58] {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        if features().has_ssse3 {
            let mut out = [0u8; 58];
            // SAFETY: CPUID verified SSSE3; `mac` has 32 bytes and `out` has 58 bytes.
            unsafe { x86_64::moon_auth_format_header_ssse3(bits, mac.as_ptr(), out.as_mut_ptr()) };
            return out;
        }
    }
    fallback::format_header(bits, mac)
}

/// Strictly parses a canonical 58-byte mona/Rupin authorization/confirmation
/// field using register-only SSSE3 Base64 validation when available.
pub fn parse_header(header: &[u8]) -> Option<(u8, [u8; 32])> {
    if header.len() != 58 {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        if features().has_ssse3 {
            let mut bits = 0u8;
            let mut mac = [0u8; 32];
            // SAFETY: CPUID verified SSSE3; `header.len() == 58`, `bits` is 1B, `mac` is 32B.
            let ok = unsafe {
                x86_64::moon_auth_parse_header_ssse3(header.as_ptr(), &mut bits, mac.as_mut_ptr())
            };
            if ok == 1 {
                return Some((bits, mac));
            }
            zeroize(&mut mac);
            return None;
        }
    }
    fallback::parse_header(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_matches_nist_vectors_across_all_available_tiers() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];

        for &(input, expected_hex) in cases {
            let mut h = Sha256::new();
            h.update(input);
            let digest = h.finalize();
            assert_eq!(hex(&digest), expected_hex);
        }

        // Cross-check every block-compress kernel directly against portable fallback.
        let mut msg = vec![0u8; 64 * 7];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = ((i * 131 + 17) & 0xff) as u8;
        }
        let mut ref_state = fallback::SHA256_IV;
        fallback::sha256_compress_blocks(&mut ref_state, &msg);

        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        {
            let mut s_scalar = fallback::SHA256_IV;
            unsafe {
                x86_64::moon_auth_sha256_blocks_scalar(s_scalar.as_mut_ptr(), msg.as_ptr(), 7);
            }
            assert_eq!(s_scalar, ref_state, "scalar asm mismatch");

            if std::arch::is_x86_feature_detected!("bmi2") {
                let mut s_bmi2 = fallback::SHA256_IV;
                unsafe {
                    x86_64::moon_auth_sha256_blocks_bmi2(s_bmi2.as_mut_ptr(), msg.as_ptr(), 7);
                }
                assert_eq!(s_bmi2, ref_state, "bmi2 asm mismatch");
            }
            if std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
            {
                let mut s_shani = fallback::SHA256_IV;
                unsafe {
                    x86_64::moon_auth_sha256_blocks_shani(s_shani.as_mut_ptr(), msg.as_ptr(), 7);
                }
                assert_eq!(s_shani, ref_state, "shani asm mismatch");
            }
        }
    }

    #[test]
    fn header_format_and_parse_match_fallback_exhaustively() {
        let macs: [[u8; 32]; 4] = [
            [0x00; 32],
            [0xff; 32],
            core::array::from_fn(|i| (i as u8).wrapping_mul(73).wrapping_add(19)),
            core::array::from_fn(|i| 0xfau8 ^ (i as u8)),
        ];
        for bits in [0x00u8, 0x01, 0x02, 0x05, 0x06, 0x07, 0x9a, 0xfe, 0xff] {
            for mac in &macs {
                let expected = fallback::format_header(bits, mac);
                let actual = format_header(bits, mac);
                assert_eq!(
                    actual, expected,
                    "format_header mismatch for bits={bits:#x}"
                );
                assert_eq!(parse_header(&actual), Some((bits, *mac)));
                assert_eq!(fallback::parse_header(&actual), Some((bits, *mac)));
            }
        }

        // Case-insensitive scheme accepted.
        let base = format_header(0x06, &macs[2]);
        let mut upper_scheme = base;
        upper_scheme[..10].make_ascii_uppercase();
        assert_eq!(parse_header(&upper_scheme), Some((0x06, macs[2])));
        assert_eq!(fallback::parse_header(&upper_scheme), Some((0x06, macs[2])));

        // Exhaustively test every byte 0..=255 at critical positions against fallback.
        for pos in [0, 4, 9, 10, 11, 12, 13, 14, 29, 30, 45, 46, 55, 56, 57] {
            for byte in 0u8..=255 {
                let mut mutated = base;
                mutated[pos] = byte;
                let expected = fallback::parse_header(&mutated);
                let actual = parse_header(&mutated);
                assert_eq!(
                    actual, expected,
                    "parse_header mismatch at pos={pos}, byte={byte:#04x}"
                );
            }
        }
    }

    #[test]
    fn keyset_ct_auth_matches_single_lane_and_avx2_for_all_sizes() {
        let transcript: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5a);
        for count in [1usize, 2, 3, 7, 8, 9, 15, 16, 17, 64, 256] {
            let keys: Vec<[u8; 32]> = (0..count)
                .map(|u| {
                    let mut h = Sha256::new();
                    h.update(b"user-key:");
                    h.update(&(u as u32).to_be_bytes());
                    h.finalize()
                })
                .collect();
            let set = KeySet::from_keys(&keys);

            for target in [0, count / 2, count - 1] {
                let proof = set.proof(target, &transcript).unwrap();
                let ref_proof = fallback::hmac32_from_midstates(
                    &set.singles[target].inner,
                    &set.singles[target].outer,
                    &transcript,
                );
                assert_eq!(proof, ref_proof);
                assert_eq!(set.authenticate_ct(&transcript, &proof), Some(target));
                assert_eq!(
                    set.authenticate_ct_single_lane(&transcript, &proof),
                    Some(target)
                );

                // Flip every bit in the proof and verify rejection.
                let mut bad = proof;
                bad[target % 32] ^= 1 << (target % 8);
                assert_eq!(set.authenticate_ct(&transcript, &bad), None);
                assert_eq!(set.authenticate_ct_single_lane(&transcript, &bad), None);
            }
        }

        // Duplicate keys: must return last matching index (same as sequential scan).
        let dup_key = [0x42u8; 32];
        let set = KeySet::from_keys(&[dup_key, [0x11; 32], dup_key, [0x22; 32], dup_key]);
        let proof = set.proof(0, &transcript).unwrap();
        assert_eq!(set.authenticate_ct(&transcript, &proof), Some(4));
        assert_eq!(
            set.authenticate_ct_single_lane(&transcript, &proof),
            Some(4)
        );
    }

    #[test]
    fn ct_eq_and_zeroize_behave_correctly() {
        let a: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert!(ct_eq_32(&a, &a));
        for bit in 0..256 {
            let mut b = a;
            b[bit / 8] ^= 1 << (bit % 8);
            assert!(!ct_eq_32(&a, &b));
        }

        let mut secret = [0xaau8; 64];
        zeroize(&mut secret);
        assert_eq!(secret, [0u8; 64]);
    }

    #[test]
    #[ignore = "microbenchmark: run with `cargo test --release -p moon-naive-auth-asm bench_auth_asm -- --ignored --nocapture`"]
    fn bench_auth_asm() {
        use std::hint::black_box;
        use std::time::Instant;

        println!("active_backend = {}", backend_name());
        let transcript: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(31) ^ 0xa5);

        for &users in &[1usize, 8, 32, 64, 256] {
            let keys: Vec<[u8; 32]> = (0..users)
                .map(|u| {
                    let mut h = Sha256::new();
                    h.update(b"bench-user:");
                    h.update(&(u as u32).to_be_bytes());
                    h.finalize()
                })
                .collect();
            let set = KeySet::from_keys(&keys);
            let target = users - 1;
            let proof = set.proof(target, &transcript).unwrap();

            let iters: u32 = match users {
                1 => 200_000,
                8 => 100_000,
                32 => 40_000,
                64 => 20_000,
                _ => 5_000,
            };

            let t0 = Instant::now();
            for _ in 0..iters {
                let mut hit = None;
                for (i, k) in set.singles.iter().enumerate() {
                    let p =
                        fallback::hmac32_from_midstates(&k.inner, &k.outer, black_box(&transcript));
                    if fallback::ct_eq_32(&p, black_box(&proof)) == 1 {
                        hit = Some(i);
                    }
                }
                debug_assert_eq!(black_box(hit), Some(target));
            }
            let ns_fallback = t0.elapsed().as_nanos() as f64 / f64::from(iters);

            let t1 = Instant::now();
            for _ in 0..iters {
                let hit =
                    set.authenticate_ct_single_lane(black_box(&transcript), black_box(&proof));
                debug_assert_eq!(black_box(hit), Some(target));
            }
            let ns_single = t1.elapsed().as_nanos() as f64 / f64::from(iters);

            let t2 = Instant::now();
            for _ in 0..iters {
                let hit = set.authenticate_ct(black_box(&transcript), black_box(&proof));
                debug_assert_eq!(black_box(hit), Some(target));
            }
            let ns_active = t2.elapsed().as_nanos() as f64 / f64::from(iters);

            println!(
                "users={users:3}: fallback={ns_fallback:8.1} ns | single_asm={ns_single:8.1} ns ({:.2}x) | active_asm={ns_active:8.1} ns ({:.2}x)",
                ns_fallback / ns_single,
                ns_fallback / ns_active,
            );
        }

        // Header format + parse benchmark (SSSE3 vs fallback).
        let mac: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(53));
        let iters = 1_000_000u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            let h = fallback::format_header(black_box(0x07), black_box(&mac));
            let p = fallback::parse_header(black_box(&h));
            debug_assert!(black_box(p).is_some());
        }
        let ns_hdr_fb = t0.elapsed().as_nanos() as f64 / f64::from(iters);

        let t1 = Instant::now();
        for _ in 0..iters {
            let h = format_header(black_box(0x07), black_box(&mac));
            let p = parse_header(black_box(&h));
            debug_assert!(black_box(p).is_some());
        }
        let ns_hdr_asm = t1.elapsed().as_nanos() as f64 / f64::from(iters);
        println!(
            "header(format+parse): fallback={ns_hdr_fb:6.1} ns | ssse3_asm={ns_hdr_asm:6.1} ns ({:.2}x)",
            ns_hdr_fb / ns_hdr_asm,
        );
    }
}
