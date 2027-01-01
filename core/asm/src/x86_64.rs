//! Linux x86_64 assembly bindings via `core::arch::global_asm!`.

use crate::KeyGroup8;
use core::arch::global_asm;

global_asm!(include_str!("asm/common.S"));
global_asm!(include_str!("asm/sha256_scalar.S"));
global_asm!(include_str!("asm/sha256_shani.S"));
global_asm!(include_str!("asm/sha256_avx2_8way.S"));

unsafe extern "C" {
    pub static moon_auth_k256: [u32; 64];

    pub fn moon_auth_zeroize(ptr: *mut u8, len: usize);
    pub fn moon_auth_ct_eq_32_sse2(a: *const u8, b: *const u8) -> u8;
    pub fn moon_auth_format_header_ssse3(bits: u8, mac32: *const u8, out58: *mut u8);
    pub fn moon_auth_parse_header_ssse3(
        hdr58: *const u8,
        out_bits: *mut u8,
        out_mac32: *mut u8,
    ) -> u8;

    pub fn moon_auth_sha256_blocks_scalar(state: *mut u32, blocks: *const u8, num_blocks: usize);
    pub fn moon_auth_sha256_blocks_bmi2(state: *mut u32, blocks: *const u8, num_blocks: usize);
    pub fn moon_auth_sha256_blocks_shani(state: *mut u32, blocks: *const u8, num_blocks: usize);

    pub fn moon_auth_hmac32_match_8way_avx2(
        group: *const KeyGroup8,
        wk_inner: *const u32,
        incoming_words: *const u32,
    ) -> u8;
}
