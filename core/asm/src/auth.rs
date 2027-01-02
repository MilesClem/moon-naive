//! Safe Rust interface to the x86_64 assembly authentication primitives:
//! SHA-256, fixed-32B HMAC-SHA256, AVX2 8-way multi-user constant-time
//! verification, SSSE3 58B Rupin header codec, and explicit zeroization.

use crate::{fallback, features};

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use crate::x86_64;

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

pub(crate) fn zeroize_u32_slice(buf: &mut [u32]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `buf` is contiguous and writable for `size_of_val(buf)` bytes.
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
/// Intentionally has no `Debug` implementation so key material never enters logs.
#[allow(missing_debug_implementations)]
pub struct KeyedHmac {
    pub(crate) inner: [u32; 8],
    pub(crate) outer: [u32; 8],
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
        block[62] = 0x03; // 768 bits = 64B ipad + 32B transcript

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

    /// Computes `HMAC-SHA256(key, chunks[0] || chunks[1] || ...)` for arbitrary
    /// streamed slices without heap allocation, reusing precomputed inner/outer
    /// midstates and scrubbing all intermediate state before returning.
    pub fn mac_chunks(&self, chunks: &[&[u8]]) -> [u8; 32] {
        let mut inner = Sha256 {
            state: self.inner,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 64,
        };
        for chunk in chunks {
            inner.update(chunk);
        }
        let mut digest = inner.finalize();

        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&digest);
        block[32] = 0x80;
        block[62] = 0x03; // 768 bits = 64B opad + 32B inner digest
        let mut outer_state = self.outer;
        compress_blocks(&mut outer_state, &block);

        let mut out = [0u8; 32];
        for (i, word) in outer_state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        zeroize(&mut digest);
        zeroize(&mut block);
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
    pub(crate) inner: [[u32; 8]; 8],
    pub(crate) outer: [[u32; 8]; 8],
}

impl KeyGroup8 {
    pub(crate) fn zeroed() -> Self {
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
    pub(crate) singles: Vec<KeyedHmac>,
    pub(crate) groups: Vec<KeyGroup8>,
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

    pub fn proof(&self, principal: usize, transcript: &[u8; 32]) -> Option<[u8; 32]> {
        self.singles.get(principal).map(|k| k.proof(transcript))
    }

    pub fn authenticate_ct(&self, transcript: &[u8; 32], incoming: &[u8; 32]) -> Option<usize> {
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        {
            let f = features();
            if f.has_avx2 && ((!f.has_shani && self.singles.len() >= 2) || self.singles.len() >= 3)
            {
                return self.authenticate_ct_avx2(transcript, incoming);
            }
        }
        self.authenticate_ct_single_lane(transcript, incoming)
    }

    pub(crate) fn authenticate_ct_single_lane(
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
            // SAFETY: CPUID verified AVX2; `group` is 32B-aligned KeyGroup8,
            // `wk_inner` has 64 u32s, and `incoming_words` has 8 u32s.
            let raw_hits = unsafe {
                x86_64::moon_auth_hmac32_match_8way_avx2(
                    group as *const KeyGroup8,
                    wk_inner.as_ptr(),
                    incoming_words.as_ptr(),
                )
            };
            let hits = raw_hits & valid_mask;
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
pub(crate) fn expand_inner_wk32(transcript: &[u8; 32]) -> [u32; 64] {
    let mut w = [0u32; 64];
    for (i, &chunk) in transcript.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(chunk);
    }
    w[8] = 0x8000_0000;
    w[15] = 0x0000_0300;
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

/// Encodes a fixed 58-byte mona/Rupin authorization/confirmation field.
pub fn format_header(bits: u8, mac: &[u8; 32]) -> [u8; 58] {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        if features().has_ssse3 {
            let mut out = [0u8; 58];
            // SAFETY: CPUID verified SSSE3; `mac` is 32B and `out` is 58B.
            unsafe { x86_64::moon_auth_format_header_ssse3(bits, mac.as_ptr(), out.as_mut_ptr()) };
            return out;
        }
    }
    fallback::format_header(bits, mac)
}

/// Strictly parses a canonical 58-byte mona/Rupin authorization/confirmation field.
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
