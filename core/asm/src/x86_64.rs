//! Unified Linux x86_64 assembly module compiled via `core::arch::global_asm!`.
//! All memory-side assembly kernels (`auth`, `codec`, `policy`) live here as
//! one cohesive compilation unit with zero external build dependencies.

use crate::auth::KeyGroup8;
use crate::codec::{CodecState, DecodeStep, DecoderState};
use crate::server::{RateBucketState, RateReserveOut};
use core::arch::global_asm;
use core::sync::atomic::AtomicUsize;

global_asm!(include_str!("asm/common.S"));
global_asm!(include_str!("asm/sha256_scalar.S"));
global_asm!(include_str!("asm/sha256_shani.S"));
global_asm!(include_str!("asm/sha256_avx2_8way.S"));
global_asm!(include_str!("asm/codec_x86_64.S"));
global_asm!(include_str!("asm/policy_x86_64.S"));
global_asm!(include_str!("asm/server_x86_64.S"));

unsafe extern "C" {
    // --- Auth & common primitives ---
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

    // --- Codec primitives ---
    pub fn moon_codec_padding_limit(mode_bits: u8, records: u8, credit: u64, payload: u64) -> u8;
    pub fn moon_codec_encode_header(
        state: *mut CodecState,
        payload: u64,
        padding: u8,
        out_hdr: *mut u8,
    ) -> i32;
    pub fn moon_codec_encode_frame(
        state: *mut CodecState,
        payload: *const u8,
        payload_len: u64,
        padding: u8,
        out: *mut u8,
        out_cap: u64,
    ) -> i64;
    pub fn moon_codec_encode_frame_avx2(
        state: *mut CodecState,
        payload: *const u8,
        payload_len: u64,
        padding: u8,
        out: *mut u8,
        out_cap: u64,
    ) -> i64;
    pub fn moon_codec_decode_slice(
        dec: *mut DecoderState,
        input: *const u8,
        input_len: u64,
        out: *mut DecodeStep,
    ) -> i32;

    // --- Policy primitives ---
    pub fn moon_policy_valid_dns_name(ptr: *const u8, len: usize) -> u8;
    pub fn moon_policy_ipv4_is_public_avx2(ip: u32) -> u8;
    pub fn moon_policy_ipv4_is_public_scalar(ip: u32) -> u8;
    pub fn moon_policy_ipv6_is_public(seg0: u16, seg1: u16) -> u8;
    pub fn moon_policy_budget_try_acquire(active: *const AtomicUsize, maximum: usize) -> u8;
    pub fn moon_policy_budget_release(active: *const AtomicUsize);

    // --- Server hot-path security & pacing primitives ---
    pub fn moon_server_normalized_header_eq(name: *const u8, canonical: *const u8, len: u64) -> u8;
    pub fn moon_server_is_proxy_header(name: *const u8, len: u64) -> u8;
    pub fn moon_server_has_ascii_upper(ptr: *const u8, len: u64) -> u8;
    pub fn moon_server_valid_http_token(ptr: *const u8, len: u64) -> u8;
    pub fn moon_server_rate_try_reserve(
        bucket: *mut RateBucketState,
        rate_bps: u64,
        now_ns: u64,
        wanted: u64,
        exact: u8,
        out: *mut RateReserveOut,
    ) -> i32;
    pub fn moon_server_rate_refund(bucket: *mut RateBucketState, bytes: u64);
}
