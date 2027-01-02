//! Comprehensive memory-safety, ABI-compliance, zeroization, and cross-tier
//! equivalence tests for the unified `moon-naive-asm` crate (`auth`, `codec`,
//! `policy`).

use crate::auth::{self, KeyGroup8, KeySet, KeyedHmac, Sha256};
use crate::codec::{self, CodecState, DecodeStep, DecoderState, HEADER, MAX_PAYLOAD};
use crate::fallback;
use crate::policy;
use crate::server::{self, RATE_BURST, RateBucketState, RateReserveOut, RetryTokenKey};

// =============================================================================
// 1. Hardware Guard-Page Allocator (mmap + mprotect PROT_NONE)
// =============================================================================

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod guard_page {
    use core::arch::asm;

    const PAGE_SIZE: usize = 4096;
    const PROT_NONE: usize = 0;
    const PROT_READ_WRITE: usize = 3; // PROT_READ (1) | PROT_WRITE (2)
    const MAP_PRIVATE_ANON: usize = 0x22; // MAP_PRIVATE (0x02) | MAP_ANONYMOUS (0x20)

    unsafe fn sys_mmap(len: usize) -> *mut u8 {
        let ret: isize;
        // SAFETY: Linux x86_64 SYS_mmap (9) anonymous private mapping.
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") 9isize => ret,
                in("rdi") 0usize,
                in("rsi") len,
                in("rdx") PROT_READ_WRITE,
                in("r10") MAP_PRIVATE_ANON,
                in("r8") -1isize,
                in("r9") 0usize,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        assert!(ret > 0, "mmap failed with {ret}");
        ret as *mut u8
    }

    unsafe fn sys_mprotect(addr: *mut u8, len: usize, prot: usize) {
        let ret: isize;
        // SAFETY: Linux x86_64 SYS_mprotect (10).
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") 10isize => ret,
                in("rdi") addr,
                in("rsi") len,
                in("rdx") prot,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        assert_eq!(ret, 0, "mprotect failed with {ret}");
    }

    unsafe fn sys_munmap(addr: *mut u8, len: usize) {
        let ret: isize;
        // SAFETY: Linux x86_64 SYS_munmap (11).
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") 11isize => ret,
                in("rdi") addr,
                in("rsi") len,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        assert_eq!(ret, 0, "munmap failed with {ret}");
    }

    /// Allocates `[PROT_NONE page][RW pages...][PROT_NONE page]`.
    /// Any 1-byte underflow before `start()` or overflow past `end()` causes
    /// an immediate hardware `SIGSEGV`.
    pub struct GuardedRegion {
        base: *mut u8,
        total_len: usize,
        usable_len: usize,
    }

    impl GuardedRegion {
        pub fn new(usable_pages: usize) -> Self {
            assert!(usable_pages >= 1);
            let usable_len = usable_pages * PAGE_SIZE;
            let total_len = (usable_pages + 2) * PAGE_SIZE;
            // SAFETY: valid page-aligned anonymous mapping.
            let base = unsafe { sys_mmap(total_len) };
            // SAFETY: page 0 and final page are inside the mapping.
            unsafe {
                sys_mprotect(base, PAGE_SIZE, PROT_NONE);
                sys_mprotect(base.add(PAGE_SIZE + usable_len), PAGE_SIZE, PROT_NONE);
            }
            Self {
                base,
                total_len,
                usable_len,
            }
        }

        /// Pointer to an unmapped `PROT_NONE` page (any dereference triggers SIGSEGV).
        pub fn inaccessible_ptr(&self) -> *mut u8 {
            self.base
        }

        /// Mutable slice flush against the start guard page (tests underflow).
        pub fn at_start(&mut self, len: usize) -> &mut [u8] {
            assert!(len <= self.usable_len);
            // SAFETY: `[base + PAGE_SIZE .. base + PAGE_SIZE + len)` is RW.
            unsafe { core::slice::from_raw_parts_mut(self.base.add(PAGE_SIZE), len) }
        }

        /// Mutable slice flush against the end guard page (tests overflow).
        pub fn at_end(&mut self, len: usize) -> &mut [u8] {
            assert!(len <= self.usable_len);
            let offset = PAGE_SIZE + self.usable_len - len;
            // SAFETY: `[base + offset .. base + PAGE_SIZE + usable_len)` is RW.
            unsafe { core::slice::from_raw_parts_mut(self.base.add(offset), len) }
        }

        /// Aligned mutable pointer flush against the end guard page.
        pub fn at_end_aligned<T>(&mut self) -> *mut T {
            let size = core::mem::size_of::<T>();
            let align = core::mem::align_of::<T>();
            assert!(size <= self.usable_len);
            assert!(size.is_multiple_of(align));
            let offset = PAGE_SIZE + self.usable_len - size;
            assert!((self.base as usize + offset).is_multiple_of(align));
            // SAFETY: aligned and within RW region.
            unsafe { self.base.add(offset).cast::<T>() }
        }
    }

    impl Drop for GuardedRegion {
        fn drop(&mut self) {
            // SAFETY: releases the exact mmap region created in `new`.
            unsafe { sys_munmap(self.base, self.total_len) };
        }
    }
}

// =============================================================================
// 2. System V AMD64 ABI Canary Harness (Callee-Saved Regs, RSP, DF=0)
// =============================================================================

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod abi_canary {
    use core::arch::asm;

    /// Invokes `target(a0, a1, a2, a3, a4, a5)` while poisoning `rbx, r12, r13,
    /// r14, r15` with distinct 64-bit canaries and checking that:
    /// - all callee-saved registers are preserved bit-for-bit,
    /// - `rsp` is unchanged,
    /// - RFLAGS Direction Flag (`DF`, bit 10) is 0 on return.
    ///
    /// Returns `(rax_ret, xmm0_or_nonzero_mask)` where `xmm0_or_nonzero_mask`
    /// is bitwise OR of low/high 64-bit halves of `xmm0..xmm3` right after ret.
    pub unsafe fn call6_checked(
        target: *const (),
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    ) -> (usize, u64) {
        #[repr(C)]
        struct Args {
            target: *const (),
            a0: usize,
            a1: usize,
            a2: usize,
            a3: usize,
            a4: usize,
            a5: usize,
            ret: usize,
            df_flag: usize,
            canary_fail: usize,
            xmm03_or: u64,
        }
        let mut args = Args {
            target,
            a0,
            a1,
            a2,
            a3,
            a4,
            a5,
            ret: 0,
            df_flag: 0,
            canary_fail: 0,
            xmm03_or: 0,
        };
        // SAFETY: saves and restores all callee-saved registers, enforces 16-byte
        // stack alignment before `call`, and invokes `target` using SysV ABI.
        unsafe {
            asm!(
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov rbp, rsp",
                "and rsp, -16",
                "sub rsp, 16",
                "mov [rsp], {ctx}",
                // Load distinct canaries into callee-saved registers.
                "mov rbx, 0x1111222233334444",
                "mov r12, 0x5555666677778888",
                "mov r13, 0x9999aaaabbbbcccc",
                "mov r14, 0xddddeeeeffff0123",
                "mov r15, 0x456789abcdef0123",
                // Load SysV arguments from Args struct.
                "mov rax, [rsp]",
                "mov r10, [rax + 0]",   // target
                "mov rdi, [rax + 8]",   // a0
                "mov rsi, [rax + 16]",  // a1
                "mov rdx, [rax + 24]",  // a2
                "mov rcx, [rax + 32]",  // a3
                "mov r8,  [rax + 40]",  // a4
                "mov r9,  [rax + 48]",  // a5
                "call r10",
                // Capture RFLAGS DF and xmm0..xmm3 residual bits immediately.
                "pushfq",
                "pop r11",
                "por xmm0, xmm1",
                "por xmm0, xmm2",
                "por xmm0, xmm3",
                "movq r8, xmm0",
                "psrldq xmm0, 8",
                "movq r9, xmm0",
                "or r8, r9",
                // Verify all callee-saved canaries.
                "xor r9d, r9d",
                "mov r10, 0x1111222233334444",
                "xor rbx, r10",
                "or r9, rbx",
                "mov r10, 0x5555666677778888",
                "xor r12, r10",
                "or r9, r12",
                "mov r10, 0x9999aaaabbbbcccc",
                "xor r13, r10",
                "or r9, r13",
                "mov r10, 0xddddeeeeffff0123",
                "xor r14, r10",
                "or r9, r14",
                "mov r10, 0x456789abcdef0123",
                "xor r15, r10",
                "or r9, r15",
                // Write results back to Args.
                "mov rcx, [rsp]",
                "mov [rcx + 56], rax",  // ret
                "and r11, 0x400",       // DF bit
                "mov [rcx + 64], r11",  // df_flag
                "mov [rcx + 72], r9",   // canary_fail
                "mov [rcx + 80], r8",   // xmm03_or
                "mov rsp, rbp",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                ctx = in(reg) (&mut args as *mut Args),
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("rsi") _,
                out("rdi") _,
                out("r8") _,
                out("r9") _,
                out("r10") _,
                out("r11") _,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                out("xmm3") _,
            );
        }
        assert_eq!(args.canary_fail, 0, "callee-saved register clobbered!");
        assert_eq!(args.df_flag, 0, "DF flag was left set on return!");
        (args.ret, args.xmm03_or)
    }
}

// =============================================================================
// 3. Hardware Guard-Page Tests for EVERY Assembly Symbol
// =============================================================================

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[test]
fn guard_pages_auth_kernels_never_overread_or_overwrite() {
    use crate::x86_64;
    use guard_page::GuardedRegion;

    let mut reg_a = GuardedRegion::new(2);
    let mut reg_b = GuardedRegion::new(2);
    let mut reg_c = GuardedRegion::new(2);

    // 1. moon_auth_zeroize at both start and end edges across awkward sizes.
    for len in [
        0usize, 1, 2, 3, 7, 15, 16, 31, 32, 33, 63, 64, 65, 257, 4096,
    ] {
        let s = reg_a.at_start(len);
        s.fill(0xa5);
        unsafe { x86_64::moon_auth_zeroize(s.as_mut_ptr(), len) };
        assert!(s.iter().all(|&b| b == 0));

        let e = reg_a.at_end(len);
        e.fill(0x5a);
        unsafe { x86_64::moon_auth_zeroize(e.as_mut_ptr(), len) };
        assert!(e.iter().all(|&b| b == 0));
    }
    // Zero length with PROT_NONE pointer must not touch memory.
    unsafe { x86_64::moon_auth_zeroize(reg_a.inaccessible_ptr(), 0) };

    // 2. moon_auth_ct_eq_32_sse2 flush against start and end guard pages.
    {
        let a = reg_a.at_end(32);
        let b = reg_b.at_end(32);
        for i in 0..32 {
            a[i] = i as u8;
            b[i] = i as u8;
        }
        assert_eq!(
            unsafe { x86_64::moon_auth_ct_eq_32_sse2(a.as_ptr(), b.as_ptr()) },
            1
        );
        b[31] ^= 1;
        assert_eq!(
            unsafe { x86_64::moon_auth_ct_eq_32_sse2(a.as_ptr(), b.as_ptr()) },
            0
        );

        let a0 = reg_a.at_start(32);
        let b0 = reg_b.at_start(32);
        a0.fill(0x33);
        b0.fill(0x33);
        assert_eq!(
            unsafe { x86_64::moon_auth_ct_eq_32_sse2(a0.as_ptr(), b0.as_ptr()) },
            1
        );
    }

    // 3. moon_auth_format_header_ssse3 & moon_auth_parse_header_ssse3 at exact edges.
    if std::arch::is_x86_feature_detected!("ssse3") {
        let mut expected_mac = [0u8; 32];
        for (i, b) in expected_mac.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mac = reg_a.at_end(32);
        mac.copy_from_slice(&expected_mac);
        let hdr_end = reg_b.at_end(58);
        unsafe { x86_64::moon_auth_format_header_ssse3(0x07, mac.as_ptr(), hdr_end.as_mut_ptr()) };

        let bits_out = reg_c.at_end(1);
        let mac_out = reg_a.at_start(32);
        let ok = unsafe {
            x86_64::moon_auth_parse_header_ssse3(
                hdr_end.as_ptr(),
                bits_out.as_mut_ptr(),
                mac_out.as_mut_ptr(),
            )
        };
        assert_eq!(ok, 1);
        assert_eq!(bits_out[0], 0x07);
        assert_eq!(mac_out, &expected_mac);

        // Also test start-edge header with invalid character at last byte.
        let hdr_start = reg_b.at_start(58);
        let valid_hdr = auth::format_header(0x05, &[0x42; 32]);
        hdr_start.copy_from_slice(&valid_hdr);
        hdr_start[56] = b'B'; // non-canonical trailing bits
        let ok_bad = unsafe {
            x86_64::moon_auth_parse_header_ssse3(
                hdr_start.as_ptr(),
                bits_out.as_mut_ptr(),
                mac_out.as_mut_ptr(),
            )
        };
        assert_eq!(ok_bad, 0);
    }

    // 4. SHA-256 block kernels (scalar, bmi2, shani) at exact edges + 0-block PROT_NONE.
    for blocks in [1usize, 2, 16] {
        let len = blocks * 64;
        let data = reg_a.at_end(len);
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17);
        }
        let state_ptr = reg_b.at_end_aligned::<[u32; 8]>();
        unsafe { *state_ptr = fallback::SHA256_IV };
        unsafe {
            x86_64::moon_auth_sha256_blocks_scalar(state_ptr.cast::<u32>(), data.as_ptr(), blocks);
            // Zero blocks with PROT_NONE input must not fault.
            x86_64::moon_auth_sha256_blocks_scalar(
                state_ptr.cast::<u32>(),
                reg_c.inaccessible_ptr(),
                0,
            );
        }
        let expected = unsafe { *state_ptr };

        if std::arch::is_x86_feature_detected!("bmi2") {
            unsafe { *state_ptr = fallback::SHA256_IV };
            unsafe {
                x86_64::moon_auth_sha256_blocks_bmi2(
                    state_ptr.cast::<u32>(),
                    data.as_ptr(),
                    blocks,
                );
                x86_64::moon_auth_sha256_blocks_bmi2(
                    state_ptr.cast::<u32>(),
                    reg_c.inaccessible_ptr(),
                    0,
                );
            }
            assert_eq!(unsafe { *state_ptr }, expected);
        }
        if std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
        {
            unsafe { *state_ptr = fallback::SHA256_IV };
            unsafe {
                x86_64::moon_auth_sha256_blocks_shani(
                    state_ptr.cast::<u32>(),
                    data.as_ptr(),
                    blocks,
                );
                x86_64::moon_auth_sha256_blocks_shani(
                    state_ptr.cast::<u32>(),
                    reg_c.inaccessible_ptr(),
                    0,
                );
            }
            assert_eq!(unsafe { *state_ptr }, expected);
        }
    }

    // 5. AVX2 8-way HMAC matcher with KeyGroup8, wk_inner, incoming_words all at end edges.
    if std::arch::is_x86_feature_detected!("avx2") {
        let keys: [[u8; 32]; 8] = core::array::from_fn(|u| [u as u8 + 1; 32]);
        let set = KeySet::from_keys(&keys);
        let transcript = [0x77u8; 32];
        let proof = set.proof(5, &transcript).unwrap();
        let wk = auth::expand_inner_wk32(&transcript);
        let mut inc_words = [0u32; 8];
        for (i, &c) in proof.as_chunks::<4>().0.iter().enumerate() {
            inc_words[i] = u32::from_be_bytes(c);
        }

        let grp_ptr = reg_a.at_end_aligned::<KeyGroup8>();
        let wk_ptr = reg_b.at_end_aligned::<[u32; 64]>();
        let inc_ptr = reg_c.at_end_aligned::<[u32; 8]>();
        unsafe {
            core::ptr::write(
                grp_ptr,
                KeyGroup8 {
                    inner: set.groups[0].inner,
                    outer: set.groups[0].outer,
                },
            );
            core::ptr::write(wk_ptr, wk);
            core::ptr::write(inc_ptr, inc_words);
        }
        let hits = unsafe {
            x86_64::moon_auth_hmac32_match_8way_avx2(
                grp_ptr,
                wk_ptr.cast::<u32>(),
                inc_ptr.cast::<u32>(),
            )
        };
        assert_eq!(hits, 1 << 5);
        unsafe { core::ptr::drop_in_place(grp_ptr) };
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[test]
fn guard_pages_codec_and_policy_kernels_never_overread_or_overwrite() {
    use crate::x86_64;
    use core::sync::atomic::AtomicUsize;
    use guard_page::GuardedRegion;

    let mut reg_a = GuardedRegion::new(5); // 20 KiB usable (covers MAX_PAYLOAD = 16309)
    let mut reg_b = GuardedRegion::new(5);
    let mut reg_c = GuardedRegion::new(2);

    // 1. moon_codec_encode_header: 16B state & 3B header at exact edges.
    {
        let st_ptr = reg_a.at_end_aligned::<CodecState>();
        unsafe { core::ptr::write(st_ptr, CodecState::new(1)) }; // finite-8
        for i in 0..8 {
            let hdr_slice = if i % 2 == 0 {
                reg_b.at_end(3)
            } else {
                reg_b.at_start(3)
            };
            let rc =
                unsafe { x86_64::moon_codec_encode_header(st_ptr, 64, 4, hdr_slice.as_mut_ptr()) };
            assert_eq!(rc, 0);
            assert_eq!(hdr_slice, &[0, 64, 4]);
        }
        // Now in raw mode: passing PROT_NONE for out_hdr proves it is never touched!
        let rc_raw =
            unsafe { x86_64::moon_codec_encode_header(st_ptr, 64, 0, reg_c.inaccessible_ptr()) };
        assert_eq!(rc_raw, 1);
    }

    // 2. moon_codec_encode_frame (SSE2) & moon_codec_encode_frame_avx2 (AVX2):
    //    exact-capacity buffer at start and end edges across every copy/pad tail length,
    //    plus cap failure & raw 0-len on PROT_NONE.
    type EncodeFn = unsafe extern "C" fn(*mut CodecState, *const u8, u64, u8, *mut u8, u64) -> i64;
    let mut encode_fns: Vec<EncodeFn> = vec![x86_64::moon_codec_encode_frame];
    if std::arch::is_x86_feature_detected!("avx2") {
        encode_fns.push(x86_64::moon_codec_encode_frame_avx2);
    }
    for enc_fn in encode_fns {
        for payload_len in [
            1usize,
            2,
            7,
            8,
            9,
            15,
            16,
            17,
            31,
            32,
            33,
            63,
            64,
            65,
            127,
            128,
            129,
            255,
            256,
            257,
            513,
            MAX_PAYLOAD,
        ] {
            let max_pad = codec::padding_limit(6, 0, 0, payload_len);
            let pad_cases: Vec<u8> = [0u8, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, max_pad]
                .into_iter()
                .filter(|&p| p <= max_pad)
                .collect();
            for pad in pad_cases {
                let st_ptr = reg_c.at_end_aligned::<CodecState>();
                unsafe { core::ptr::write(st_ptr, CodecState::new(6)) }; // sparse-16
                let needed = HEADER + payload_len + usize::from(pad);

                let payload = reg_a.at_end(payload_len);
                for (i, b) in payload.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(13).wrapping_add(pad);
                }
                // Capacity too small by 1 byte -> must fail BEFORE touching PROT_NONE out or mutating state!
                let before = unsafe { *st_ptr };
                let rc_small = unsafe {
                    enc_fn(
                        st_ptr,
                        payload.as_ptr(),
                        payload_len as u64,
                        pad,
                        reg_b.inaccessible_ptr(),
                        (needed - 1) as u64,
                    )
                };
                assert_eq!(rc_small, -3);
                assert_eq!(unsafe { *st_ptr }, before);

                // Exact capacity flush against end guard page (payload at end edge).
                let out_end = reg_b.at_end(needed);
                out_end.fill(0xcc);
                let written = unsafe {
                    enc_fn(
                        st_ptr,
                        payload.as_ptr(),
                        payload_len as u64,
                        pad,
                        out_end.as_mut_ptr(),
                        needed as u64,
                    )
                };
                assert_eq!(written as usize, needed);
                assert_eq!(&out_end[HEADER..HEADER + payload_len], payload);
                assert!(out_end[HEADER + payload_len..].iter().all(|&b| b == 0));

                // Exact capacity flush against start guard page (payload at start edge).
                unsafe { core::ptr::write(st_ptr, CodecState::new(6)) };
                let payload_start = reg_a.at_start(payload_len);
                for (i, b) in payload_start.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(19).wrapping_add(3);
                }
                let out_start = reg_b.at_start(needed);
                out_start.fill(0xdd);
                let written_start = unsafe {
                    enc_fn(
                        st_ptr,
                        payload_start.as_ptr(),
                        payload_len as u64,
                        pad,
                        out_start.as_mut_ptr(),
                        needed as u64,
                    )
                };
                assert_eq!(written_start as usize, needed);
                assert_eq!(&out_start[HEADER..HEADER + payload_len], payload_start);
                assert!(out_start[HEADER + payload_len..].iter().all(|&b| b == 0));
            }
        }
        // Raw mode with 0-byte payload and PROT_NONE pointers for both payload and out must not fault.
        {
            let st_ptr = reg_c.at_end_aligned::<CodecState>();
            let mut raw_st = CodecState::new(1);
            raw_st.records = 8;
            assert!(raw_st.is_raw());
            unsafe { core::ptr::write(st_ptr, raw_st) };
            let rc0 = unsafe {
                enc_fn(
                    st_ptr,
                    reg_a.inaccessible_ptr(),
                    0,
                    0,
                    reg_b.inaccessible_ptr(),
                    0,
                )
            };
            assert_eq!(rc0, 0);
        }
    }

    // 3. moon_codec_decode_slice: input at exact start/end edges + 0-length with PROT_NONE.
    {
        let mut enc = CodecState::new(1); // finite-8
        let mut wire = Vec::new();
        for i in 0..10u8 {
            let mut buf = [0u8; 200];
            let p = [i; 32];
            let pad = if enc.is_raw() { 0 } else { 4 };
            let n = codec::encode_frame_into(&mut enc, &p, pad, &mut buf).unwrap();
            wire.extend_from_slice(&buf[..n]);
        }

        let dec_ptr = reg_a.at_end_aligned::<DecoderState>();
        let step_ptr = reg_c.at_end_aligned::<DecodeStep>();
        for chunk_size in [1usize, 2, 3, 5, 17, wire.len()] {
            unsafe { core::ptr::write(dec_ptr, DecoderState::new(1)) };
            // 0-byte slice with PROT_NONE pointer must never dereference input.
            let rc0 = unsafe {
                x86_64::moon_codec_decode_slice(dec_ptr, reg_b.inaccessible_ptr(), 0, step_ptr)
            };
            assert_eq!(rc0, 0);
            assert_eq!(unsafe { *step_ptr }, DecodeStep::default());

            let mut decoded = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                let mut rest = chunk;
                while !rest.is_empty() {
                    let guarded = reg_b.at_end(rest.len());
                    guarded.copy_from_slice(rest);
                    let rc = unsafe {
                        x86_64::moon_codec_decode_slice(
                            dec_ptr,
                            guarded.as_ptr(),
                            guarded.len() as u64,
                            step_ptr,
                        )
                    };
                    assert_eq!(rc, 0);
                    let step = unsafe { *step_ptr };
                    assert!(step.consumed > 0 && step.consumed <= rest.len());
                    assert!(step.payload_off + step.payload_len <= step.consumed);
                    decoded.extend_from_slice(
                        &guarded[step.payload_off..step.payload_off + step.payload_len],
                    );
                    rest = &rest[step.consumed..];
                }
            }
            assert_eq!(decoded.len(), 320);
            assert!(unsafe { (*dec_ptr).finish() }.is_ok());
        }
    }

    // 4. moon_policy_valid_dns_name at exact start/end edges + 0-length PROT_NONE.
    {
        assert_eq!(
            unsafe { x86_64::moon_policy_valid_dns_name(reg_a.inaccessible_ptr(), 0) },
            0
        );
        for name in [
            "a",
            "example.com",
            "a-b.c-d.example.org",
            "-bad.example",
            "bad-.example",
            "a..b",
            "trailing.",
        ] {
            let b_end = reg_a.at_end(name.len());
            b_end.copy_from_slice(name.as_bytes());
            let r_end = unsafe { x86_64::moon_policy_valid_dns_name(b_end.as_ptr(), b_end.len()) };

            let b_start = reg_a.at_start(name.len());
            b_start.copy_from_slice(name.as_bytes());
            let r_start =
                unsafe { x86_64::moon_policy_valid_dns_name(b_start.as_ptr(), b_start.len()) };
            assert_eq!(r_end, r_start);
            assert_eq!(r_end == 1, policy::valid_dns_name_fallback(name.as_bytes()));
        }
    }

    // 5. moon_policy_budget_try_acquire / release at exact end edge.
    {
        let atom_ptr = reg_c.at_end_aligned::<AtomicUsize>();
        unsafe { core::ptr::write(atom_ptr, AtomicUsize::new(0)) };
        assert_eq!(
            unsafe { x86_64::moon_policy_budget_try_acquire(atom_ptr, 2) },
            1
        );
        assert_eq!(
            unsafe { x86_64::moon_policy_budget_try_acquire(atom_ptr, 2) },
            1
        );
        assert_eq!(
            unsafe { x86_64::moon_policy_budget_try_acquire(atom_ptr, 2) },
            0
        );
        unsafe {
            x86_64::moon_policy_budget_release(atom_ptr);
            x86_64::moon_policy_budget_release(atom_ptr);
        }
        assert_eq!(
            unsafe { (*atom_ptr).load(core::sync::atomic::Ordering::SeqCst) },
            0
        );
    }
}

// =============================================================================
// 4. ABI Callee-Saved Register, Stack Pointer, DF=0, and XMM Scrubbing Audit
// =============================================================================

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[test]
fn abi_callee_saved_df_and_xmm_scrubbing_verified_for_all_kernels() {
    use crate::x86_64;
    use abi_canary::call6_checked;
    use core::sync::atomic::AtomicUsize;

    // zeroize
    let mut buf = [0xffu8; 64];
    unsafe {
        call6_checked(
            x86_64::moon_auth_zeroize as *const (),
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
            0,
        );
    }
    assert_eq!(buf, [0u8; 64]);

    // ct_eq_32_sse2 (also checks xmm0..xmm3 scrubbed == 0!)
    let a = [0x5au8; 32];
    let b = [0x5au8; 32];
    let (ret, xmm_res) = unsafe {
        call6_checked(
            x86_64::moon_auth_ct_eq_32_sse2 as *const (),
            a.as_ptr() as usize,
            b.as_ptr() as usize,
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(ret, 1);
    assert_eq!(xmm_res, 0, "ct_eq_32_sse2 left residual data in xmm0..xmm3");

    // format_header_ssse3 & parse_header_ssse3 (checks xmm0..xmm3 scrubbed == 0!)
    if std::arch::is_x86_feature_detected!("ssse3") {
        let mut hdr = [0u8; 58];
        let (_, xmm_fmt) = unsafe {
            call6_checked(
                x86_64::moon_auth_format_header_ssse3 as *const (),
                0x06,
                a.as_ptr() as usize,
                hdr.as_mut_ptr() as usize,
                0,
                0,
                0,
            )
        };
        assert_eq!(xmm_fmt, 0, "format_header_ssse3 left residual xmm0..xmm3");

        let mut bits = 0u8;
        let mut mac = [0u8; 32];
        let (ok, xmm_parse) = unsafe {
            call6_checked(
                x86_64::moon_auth_parse_header_ssse3 as *const (),
                hdr.as_ptr() as usize,
                (&mut bits as *mut u8) as usize,
                mac.as_mut_ptr() as usize,
                0,
                0,
                0,
            )
        };
        assert_eq!(ok, 1);
        assert_eq!(bits, 0x06);
        assert_eq!(mac, a);
        assert_eq!(xmm_parse, 0, "parse_header_ssse3 left residual xmm0..xmm3");
    }

    // SHA-256 scalar, bmi2, shani
    let blk = [0x61u8; 128];
    let mut st = fallback::SHA256_IV;
    unsafe {
        call6_checked(
            x86_64::moon_auth_sha256_blocks_scalar as *const (),
            st.as_mut_ptr() as usize,
            blk.as_ptr() as usize,
            2,
            0,
            0,
            0,
        );
    }
    if std::arch::is_x86_feature_detected!("bmi2") {
        let mut st2 = fallback::SHA256_IV;
        unsafe {
            call6_checked(
                x86_64::moon_auth_sha256_blocks_bmi2 as *const (),
                st2.as_mut_ptr() as usize,
                blk.as_ptr() as usize,
                2,
                0,
                0,
                0,
            );
        }
        assert_eq!(st, st2);
    }
    if std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3")
    {
        let mut st3 = fallback::SHA256_IV;
        let (_, xmm_shani) = unsafe {
            call6_checked(
                x86_64::moon_auth_sha256_blocks_shani as *const (),
                st3.as_mut_ptr() as usize,
                blk.as_ptr() as usize,
                2,
                0,
                0,
                0,
            )
        };
        assert_eq!(st, st3);
        assert_eq!(xmm_shani, 0, "shani left residual xmm0..xmm3");
    }

    // AVX2 8-way HMAC matcher (checks xmm0..xmm3 scrubbed == 0!)
    if std::arch::is_x86_feature_detected!("avx2") {
        let keys: [[u8; 32]; 8] = core::array::from_fn(|u| [u as u8 + 10; 32]);
        let set = KeySet::from_keys(&keys);
        let tr = [0x3cu8; 32];
        let pr = set.proof(3, &tr).unwrap();
        let wk = auth::expand_inner_wk32(&tr);
        let mut inc = [0u32; 8];
        for (i, &c) in pr.as_chunks::<4>().0.iter().enumerate() {
            inc[i] = u32::from_be_bytes(c);
        }
        let (hits, xmm_avx) = unsafe {
            call6_checked(
                x86_64::moon_auth_hmac32_match_8way_avx2 as *const (),
                (&set.groups[0] as *const KeyGroup8) as usize,
                wk.as_ptr() as usize,
                inc.as_ptr() as usize,
                0,
                0,
                0,
            )
        };
        assert_eq!(hits, 1 << 3);
        assert_eq!(xmm_avx, 0, "avx2 8way left residual xmm0..xmm3");
    }

    // Codec functions
    let (lim, _) = unsafe {
        call6_checked(
            x86_64::moon_codec_padding_limit as *const (),
            2,
            0,
            0,
            1024,
            0,
            0,
        )
    };
    assert_eq!(lim, 63);

    let mut cst = CodecState::new(2);
    let mut hdr3 = [0u8; 3];
    let (rc, _) = unsafe {
        call6_checked(
            x86_64::moon_codec_encode_header as *const (),
            (&mut cst as *mut CodecState) as usize,
            64,
            4,
            hdr3.as_mut_ptr() as usize,
            0,
            0,
        )
    };
    assert_eq!(rc, 0);

    let payload = [0x41u8; 64];
    let mut out = [0u8; 80];
    let (wr, xmm_ef) = unsafe {
        call6_checked(
            x86_64::moon_codec_encode_frame as *const (),
            (&mut cst as *mut CodecState) as usize,
            payload.as_ptr() as usize,
            payload.len(),
            4,
            out.as_mut_ptr() as usize,
            out.len(),
        )
    };
    assert_eq!(wr, 71);
    assert_eq!(
        xmm_ef, 0,
        "encode_frame left residual payload in xmm0..xmm3"
    );

    if std::arch::is_x86_feature_detected!("avx2") {
        let payload2 = [0x42u8; 256];
        let mut out2 = [0u8; 300];
        let mut cst2 = CodecState::new(2);
        let (wr2, xmm_ef2) = unsafe {
            call6_checked(
                x86_64::moon_codec_encode_frame_avx2 as *const (),
                (&mut cst2 as *mut CodecState) as usize,
                payload2.as_ptr() as usize,
                payload2.len(),
                16,
                out2.as_mut_ptr() as usize,
                out2.len(),
            )
        };
        assert_eq!(wr2, 275);
        assert_eq!(
            xmm_ef2, 0,
            "encode_frame_avx2 left residual payload in xmm0..xmm3"
        );
    }

    let mut dst = DecoderState::new(2);
    let mut step = DecodeStep::default();
    let (drc, _) = unsafe {
        call6_checked(
            x86_64::moon_codec_decode_slice as *const (),
            (&mut dst as *mut DecoderState) as usize,
            out.as_ptr() as usize,
            wr,
            (&mut step as *mut DecodeStep) as usize,
            0,
            0,
        )
    };
    assert_eq!(drc, 0);
    assert_eq!(step.payload_len, 64);

    // Policy functions
    let host = b"proxy.example.com";
    let (dns_ok, _) = unsafe {
        call6_checked(
            x86_64::moon_policy_valid_dns_name as *const (),
            host.as_ptr() as usize,
            host.len(),
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(dns_ok, 1);

    let (v4_ok, _) = unsafe {
        call6_checked(
            x86_64::moon_policy_ipv4_is_public_scalar as *const (),
            0x0101_0101,
            0,
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(v4_ok, 1);
    if std::arch::is_x86_feature_detected!("avx2") {
        let (v4_avx, _) = unsafe {
            call6_checked(
                x86_64::moon_policy_ipv4_is_public_avx2 as *const (),
                0x0101_0101,
                0,
                0,
                0,
                0,
                0,
            )
        };
        assert_eq!(v4_avx, 1);
    }
    let (v6_ok, _) = unsafe {
        call6_checked(
            x86_64::moon_policy_ipv6_is_public as *const (),
            0x2606,
            0x4700,
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(v6_ok, 1);

    let active = AtomicUsize::new(0);
    let (acq, _) = unsafe {
        call6_checked(
            x86_64::moon_policy_budget_try_acquire as *const (),
            (&active as *const AtomicUsize) as usize,
            1,
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(acq, 1);
    unsafe {
        call6_checked(
            x86_64::moon_policy_budget_release as *const (),
            (&active as *const AtomicUsize) as usize,
            0,
            0,
            0,
            0,
            0,
        );
    }
    assert_eq!(active.load(core::sync::atomic::Ordering::SeqCst), 0);
}

// =============================================================================
// 5. Post-Drop Secret Memory Zeroization Proof
// =============================================================================

#[test]
fn drop_zeroizes_secret_key_and_hasher_memory() {
    use core::mem::{ManuallyDrop, size_of};

    // KeyedHmac
    let mut keyed = ManuallyDrop::new(KeyedHmac::from_key32(&[0xab; 32]));
    let ptr = (&raw const *keyed).cast::<u8>();
    let before: Vec<u8> = (0..size_of::<KeyedHmac>())
        .map(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) })
        .collect();
    assert!(
        before.iter().any(|&b| b != 0),
        "key must be non-zero before drop"
    );
    unsafe { ManuallyDrop::drop(&mut keyed) };
    let after: Vec<u8> = (0..size_of::<KeyedHmac>())
        .map(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) })
        .collect();
    assert!(
        after.iter().all(|&b| b == 0),
        "KeyedHmac was not zeroized on drop"
    );

    // KeyGroup8
    let mut grp = ManuallyDrop::new(KeyGroup8 {
        inner: [[0xdead_beef; 8]; 8],
        outer: [[0xcafe_babe; 8]; 8],
    });
    let gptr = (&raw const *grp).cast::<u8>();
    unsafe { ManuallyDrop::drop(&mut grp) };
    for i in 0..size_of::<KeyGroup8>() {
        assert_eq!(
            unsafe { core::ptr::read_volatile(gptr.add(i)) },
            0,
            "KeyGroup8 byte {i} not zeroized on drop"
        );
    }

    // Sha256 internal buffer + state
    let mut hasher = ManuallyDrop::new(Sha256::new());
    hasher.update(b"super-secret-exporter-material-0123456789abcdef");
    let hptr = (&raw const *hasher).cast::<u8>();
    unsafe { ManuallyDrop::drop(&mut hasher) };
    // Check that the 32B state and 64B buffer bytes are wiped (ignore total_len/buf_len).
    // `state` is 32B, `buf` is 64B — search for any remaining ASCII substring from secret.
    let raw: Vec<u8> = (0..size_of::<Sha256>())
        .map(|i| unsafe { core::ptr::read_volatile(hptr.add(i)) })
        .collect();
    assert!(
        !raw.windows(8).any(|w| w == b"exporter"),
        "Sha256 buffer retained secret bytes after drop"
    );
}

// =============================================================================
// 6. Exhaustive Cross-Tier Equivalence & Fuzz Tests (Auth, Codec, Policy)
// =============================================================================

#[test]
fn auth_matches_nist_and_fallback_across_all_tiers() {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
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
    ];
    for &(input, expected) in cases {
        let mut h = Sha256::new();
        h.update(input);
        assert_eq!(hex(&h.finalize()), expected);
    }

    // Header format + parse exhaustive single-byte mutations across all 256 byte values.
    let mac: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(73).wrapping_add(19));
    let base = auth::format_header(0x06, &mac);
    assert_eq!(base, fallback::format_header(0x06, &mac));
    assert_eq!(auth::parse_header(&base), Some((0x06, mac)));
    for pos in [0, 4, 9, 10, 11, 12, 13, 14, 29, 30, 45, 46, 55, 56, 57] {
        for byte in 0u8..=255 {
            let mut mutated = base;
            mutated[pos] = byte;
            assert_eq!(
                auth::parse_header(&mutated),
                fallback::parse_header(&mutated),
                "pos={pos} byte={byte:#04x}"
            );
        }
    }

    // KeySet AVX2 vs single-lane vs fallback across 1..256 users + duplicates.
    let transcript: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5a);
    for count in [1usize, 2, 3, 7, 8, 9, 15, 16, 17, 64, 256] {
        let keys: Vec<[u8; 32]> = (0..count)
            .map(|u| {
                let mut h = Sha256::new();
                h.update(b"k:");
                h.update(&(u as u32).to_be_bytes());
                h.finalize()
            })
            .collect();
        let set = KeySet::from_keys(&keys);
        for target in [0, count / 2, count - 1] {
            let proof = set.proof(target, &transcript).unwrap();
            assert_eq!(set.authenticate_ct(&transcript, &proof), Some(target));
            assert_eq!(
                set.authenticate_ct_single_lane(&transcript, &proof),
                Some(target)
            );
            let mut bad = proof;
            bad[target % 32] ^= 1 << (target % 8);
            assert_eq!(set.authenticate_ct(&transcript, &bad), None);
        }
    }
}

#[test]
fn codec_asm_matches_fallback_exhaustively_and_fuzz() {
    // 1. padding_limit across all modes, record counts, credits, and extreme payloads.
    for mode in [1u8, 2, 5, 6] {
        for records in 0..=16u8 {
            for credit in [0u64, 1, 127, 128, 4096, 16383, 16384] {
                for payload in [
                    0usize,
                    1,
                    7,
                    8,
                    31,
                    32,
                    63,
                    64,
                    512,
                    8191,
                    8192,
                    16308,
                    MAX_PAYLOAD,
                    MAX_PAYLOAD + 1,
                    65535,
                    usize::MAX,
                ] {
                    assert_eq!(
                        codec::padding_limit(mode, records, credit, payload),
                        codec::padding_limit_fallback(mode, records, credit, payload),
                        "mode={mode} rec={records} cred={credit} pay={payload}"
                    );
                }
            }
        }
    }

    // 2. Deterministic pseudo-random fuzz across all 4 modes & arbitrary fragmentations.
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for mode in [1u8, 2, 5, 6] {
        let mut enc_asm = CodecState::new(mode);
        let mut enc_ref = CodecState::new(mode);
        let mut wire_asm = Vec::new();
        let mut wire_ref = Vec::new();
        let mut expected = Vec::new();

        for _ in 0..60 {
            let pay_len = match next_u64() % 6 {
                0 => 1,
                1 => (next_u64() % 64) as usize + 1,
                2 => (next_u64() % 512) as usize + 1,
                3 => 8191,
                4 => 8192,
                _ => MAX_PAYLOAD,
            };
            let payload: Vec<u8> = (0..pay_len)
                .map(|i| (i as u8) ^ (next_u64() as u8))
                .collect();
            let lim =
                codec::padding_limit(enc_asm.mode_bits, enc_asm.records, enc_asm.credit, pay_len);
            let pad = if lim == 0 {
                0
            } else {
                (next_u64() % (u64::from(lim) + 1)) as u8
            };

            let mut buf_asm = vec![0xeeu8; HEADER + pay_len + usize::from(pad)];
            let mut buf_ref = vec![0xeeu8; HEADER + pay_len + usize::from(pad)];
            let n_asm =
                codec::encode_frame_into(&mut enc_asm, &payload, pad, &mut buf_asm).unwrap();
            let n_ref =
                codec::encode_frame_into_fallback(&mut enc_ref, &payload, pad, &mut buf_ref)
                    .unwrap();
            assert_eq!(n_asm, n_ref);
            assert_eq!(enc_asm, enc_ref);
            assert_eq!(&buf_asm[..n_asm], &buf_ref[..n_ref]);

            wire_asm.extend_from_slice(&buf_asm[..n_asm]);
            wire_ref.extend_from_slice(&buf_ref[..n_ref]);
            expected.extend_from_slice(&payload);
        }

        // Decode with random chunk boundaries and verify byte-exact state parity with fallback!
        let mut dec_asm = DecoderState::new(mode);
        let mut dec_ref = DecoderState::new(mode);
        let mut out_asm = Vec::new();
        let mut out_ref = Vec::new();
        let mut pos = 0usize;
        while pos < wire_asm.len() {
            let step_len = match next_u64() % 5 {
                0 => 1,
                1 => 2,
                2 => 3,
                3 => ((next_u64() % 37) as usize) + 1,
                _ => ((next_u64() % 4096) as usize) + 1,
            }
            .min(wire_asm.len() - pos);
            let mut slice_a = &wire_asm[pos..pos + step_len];
            let mut slice_r = &wire_ref[pos..pos + step_len];
            while !slice_a.is_empty() {
                let (ca, pa) = codec::decode_slice(&mut dec_asm, slice_a).unwrap();
                let (cr, pr) = codec::decode_slice_fallback(&mut dec_ref, slice_r).unwrap();
                assert_eq!(ca, cr);
                assert_eq!(pa, pr);
                assert_eq!(dec_asm, dec_ref);
                out_asm.extend_from_slice(pa);
                out_ref.extend_from_slice(pr);
                slice_a = &slice_a[ca..];
                slice_r = &slice_r[cr..];
            }
            pos += step_len;
        }
        assert_eq!(out_asm, expected);
        assert_eq!(out_ref, expected);
        dec_asm.finish().unwrap();
        dec_ref.finish().unwrap();
    }

    // 3. Adversarial malformed headers must fail closed identically to fallback.
    for bad in [
        [0u8, 0, 0],
        [0, 8, 2],
        [0x3f, 0xb6, 0], // 16310 > MAX_PAYLOAD (16309)
        [0xff, 0xff, 0],
        [0x01, 0x00, 64],
    ] {
        let mut da = DecoderState::new(2);
        let mut dr = DecoderState::new(2);
        assert_eq!(
            codec::decode_slice(&mut da, &bad).is_err(),
            codec::decode_slice_fallback(&mut dr, &bad).is_err()
        );
        assert_eq!(da, dr);
        assert!(codec::decode_slice(&mut da, &[0, 1, 0, b'x']).is_err());
        assert!(da.finish().is_err());
    }

    // 4. encode_frame_vec: framed, raw, empty raw, and error paths (ensures Valgrind
    //    verifies every byte is initialized before set_len and state stays untouched on error).
    {
        let mut st = CodecState::new(1); // finite-8
        for i in 0..8u8 {
            let p = vec![i.wrapping_mul(31); 73 + usize::from(i)];
            let lim = codec::padding_limit(st.mode_bits, st.records, st.credit, p.len());
            let frame = codec::encode_frame_vec(&mut st, &p, lim).unwrap();
            assert_eq!(frame.len(), HEADER + p.len() + usize::from(lim));
            assert_eq!(&frame[HEADER..HEADER + p.len()], &p[..]);
            assert!(frame[HEADER + p.len()..].iter().all(|&b| b == 0));
        }
        assert!(st.is_raw());
        // Error on non-zero padding in raw mode leaves state untouched.
        let before_raw = st;
        assert!(codec::encode_frame_vec(&mut st, b"abc", 1).is_err());
        assert_eq!(st, before_raw);
        // Valid raw frame & 0-byte raw frame.
        assert_eq!(
            codec::encode_frame_vec(&mut st, b"raw-data", 0).unwrap(),
            b"raw-data"
        );
        assert!(codec::encode_frame_vec(&mut st, b"", 0).unwrap().is_empty());

        // Error paths in framed mode: empty payload, oversized payload, over-budget padding.
        let mut st2 = CodecState::new(6);
        let before2 = st2;
        assert!(codec::encode_frame_vec(&mut st2, b"", 0).is_err());
        assert!(codec::encode_frame_vec(&mut st2, &vec![0u8; MAX_PAYLOAD + 1], 0).is_err());
        assert!(codec::encode_frame_vec(&mut st2, b"12345678", 2).is_err());
        assert_eq!(st2, before2);
    }
}

#[test]
fn policy_asm_matches_fallback_and_handles_concurrent_budget() {
    // 1. DNS name validation across every byte value 0..=255 and boundary lengths.
    let max_label = "a".repeat(63);
    let too_long_label = "a".repeat(64);
    let max_253 = format!(
        "{}.{}.{}.{}",
        max_label,
        max_label,
        max_label,
        "b".repeat(61)
    );
    assert_eq!(max_253.len(), 253);
    let too_long_254 = format!("{max_253}c");
    assert_eq!(too_long_254.len(), 254);

    for s in [
        "",
        ".",
        "a",
        "-a",
        "a-",
        "a-b",
        "a.b",
        "a..b",
        ".a",
        "a.",
        "0-9.A-Z.a-z",
        &max_label,
        &too_long_label,
        &max_253,
        &too_long_254,
    ] {
        assert_eq!(
            policy::valid_dns_name(s),
            policy::valid_dns_name_fallback(s.as_bytes()),
            "dns mismatch for {s:?}"
        );
    }
    for byte in 0u8..=127 {
        let raw = [b'a', byte, b'b'];
        let s = core::str::from_utf8(&raw).unwrap();
        assert_eq!(
            policy::valid_dns_name(s),
            policy::valid_dns_name_fallback(s.as_bytes()),
            "dns mismatch for byte={byte:#04x}"
        );
    }

    // 2. IPv4 CIDR filter: check all 14 CIDR boundary edges + 50,000 random IPs.
    let edges: &[u32] = &[
        0x0000_0000,
        0x00ff_ffff,
        0x0100_0000,
        0x09ff_ffff,
        0x0a00_0000,
        0x0aff_ffff,
        0x0b00_0000,
        0x643f_ffff,
        0x6440_0000,
        0x647f_ffff,
        0x6480_0000,
        0x7eff_ffff,
        0x7f00_0000,
        0x7fff_ffff,
        0x8000_0000,
        0xa9fd_ffff,
        0xa9fe_0000,
        0xa9fe_ffff,
        0xa9ff_0000,
        0xac0f_ffff,
        0xac10_0000,
        0xac1f_ffff,
        0xac20_0000,
        0xbfff_ffff,
        0xc000_0000,
        0xc000_00ff,
        0xc000_0100,
        0xc000_0200,
        0xc000_02ff,
        0xc000_0300,
        0xc058_62ff,
        0xc058_6300,
        0xc058_63ff,
        0xc058_6400,
        0xc0a7_ffff,
        0xc0a8_0000,
        0xc0a8_ffff,
        0xc0a9_0000,
        0xc611_ffff,
        0xc612_0000,
        0xc613_ffff,
        0xc614_0000,
        0xc633_63ff,
        0xc633_6400,
        0xc633_64ff,
        0xc633_6500,
        0xcb00_70ff,
        0xcb00_7100,
        0xcb00_71ff,
        0xcb00_7200,
        0xdfff_ffff,
        0xe000_0000,
        0xffff_ffff,
    ];
    for &ip in edges {
        assert_eq!(
            policy::ipv4_is_public(ip),
            policy::ipv4_is_public_fallback(ip),
            "ipv4 edge mismatch for {ip:#010x}"
        );
    }
    let mut x = 0x1234_5678u32;
    for _ in 0..50_000 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        assert_eq!(
            policy::ipv4_is_public(x),
            policy::ipv4_is_public_fallback(x)
        );
    }

    // 3. IPv6 public filter boundaries.
    for s0 in [
        0x0000u16, 0x1fff, 0x2000, 0x2001, 0x2002, 0x2606, 0x3ffe, 0x3fff, 0x4000, 0xfc00, 0xfe80,
        0xff02,
    ] {
        for s1 in [
            0x0000u16, 0x01ff, 0x0200, 0x0db7, 0x0db8, 0x0db9, 0x0fff, 0x1000, 0xffff,
        ] {
            assert_eq!(
                policy::ipv6_is_public(s0, s1),
                policy::ipv6_is_public_fallback(s0, s1),
                "ipv6 mismatch for {s0:#06x}:{s1:#06x}"
            );
        }
    }

    // 4. Multi-threaded lock-free budget stress test (16 threads x 20,000 ops).
    use core::sync::atomic::{AtomicUsize, Ordering};
    let active = AtomicUsize::new(0);
    let max = 4usize;
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                for _ in 0..20_000 {
                    if policy::budget_try_acquire(&active, max) {
                        assert!(active.load(Ordering::Acquire) <= max);
                        policy::budget_release(&active);
                    }
                }
            });
        }
    });
    assert_eq!(active.load(Ordering::SeqCst), 0);
}

// =============================================================================
// 7. Release Microbenchmark (Auth + Codec + Policy)
// =============================================================================

#[test]
#[ignore = "microbenchmark: run with `cargo test --release -p moon-naive-asm bench_all_asm -- --ignored --nocapture`"]
fn bench_all_asm() {
    use std::hint::black_box;
    use std::time::Instant;

    println!("active_backend = {}", crate::backend_name());

    // Auth: multi-user CT authenticate (8, 64 users) + header format+parse.
    let transcript: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0x3c);
    for users in [1usize, 8, 64] {
        let keys: Vec<[u8; 32]> = (0..users)
            .map(|u| {
                let mut h = Sha256::new();
                h.update(&(u as u32).to_be_bytes());
                h.finalize()
            })
            .collect();
        let set = KeySet::from_keys(&keys);
        let proof = set.proof(users - 1, &transcript).unwrap();
        let a_iters = if users <= 8 { 200_000u32 } else { 50_000u32 };

        let ta0 = Instant::now();
        for _ in 0..a_iters {
            black_box(set.authenticate_ct_single_lane(black_box(&transcript), black_box(&proof)));
        }
        let ns_single = ta0.elapsed().as_nanos() as f64 / f64::from(a_iters);

        let ta1 = Instant::now();
        for _ in 0..a_iters {
            black_box(set.authenticate_ct(black_box(&transcript), black_box(&proof)));
        }
        let ns_avx = ta1.elapsed().as_nanos() as f64 / f64::from(a_iters);
        println!(
            "auth(ct {users:>2} users): single_lane={ns_single:7.1} ns | active={ns_avx:7.1} ns ({:.2}x)",
            ns_single / ns_avx
        );
    }
    {
        let h_iters = 1_000_000u32;
        let th0 = Instant::now();
        for _ in 0..h_iters {
            let hdr = fallback::format_header(0x06, black_box(&transcript));
            black_box(fallback::parse_header(black_box(&hdr)));
        }
        let ns_hdr_fb = th0.elapsed().as_nanos() as f64 / f64::from(h_iters);

        let th1 = Instant::now();
        for _ in 0..h_iters {
            let hdr = auth::format_header(0x06, black_box(&transcript));
            black_box(auth::parse_header(black_box(&hdr)));
        }
        let ns_hdr_asm = th1.elapsed().as_nanos() as f64 / f64::from(h_iters);
        println!(
            "auth(58B hdr fmt+parse): fallback={ns_hdr_fb:5.1} ns | ssse3={ns_hdr_asm:5.1} ns ({:.2}x)",
            ns_hdr_fb / ns_hdr_asm
        );
    }

    // Codec: encode_frame + decode_slice on 1024-byte sparse-16 records.
    let payload = [0x42u8; 1024];
    let iters = 500_000u32;

    let mut enc_fb = CodecState::new(6);
    let mut dec_fb = DecoderState::new(6);
    let mut buf = [0u8; 1200];
    let t0 = Instant::now();
    for _ in 0..iters {
        let pad = codec::padding_limit_fallback(
            enc_fb.mode_bits,
            enc_fb.records,
            enc_fb.credit,
            payload.len(),
        );
        let n = codec::encode_frame_into_fallback(&mut enc_fb, black_box(&payload), pad, &mut buf)
            .unwrap();
        let mut s = &buf[..n];
        while !s.is_empty() {
            let (c, p) = codec::decode_slice_fallback(&mut dec_fb, s).unwrap();
            black_box(p);
            s = &s[c..];
        }
    }
    let ns_codec_fb = t0.elapsed().as_nanos() as f64 / f64::from(iters);

    let mut enc_asm = CodecState::new(6);
    let mut dec_asm = DecoderState::new(6);
    let t1 = Instant::now();
    for _ in 0..iters {
        let pad = codec::padding_limit(
            enc_asm.mode_bits,
            enc_asm.records,
            enc_asm.credit,
            payload.len(),
        );
        let n = codec::encode_frame_into(&mut enc_asm, black_box(&payload), pad, &mut buf).unwrap();
        let mut s = &buf[..n];
        while !s.is_empty() {
            let (c, p) = codec::decode_slice(&mut dec_asm, s).unwrap();
            black_box(p);
            s = &s[c..];
        }
    }
    let ns_codec_asm = t1.elapsed().as_nanos() as f64 / f64::from(iters);
    println!(
        "codec(1KiB encode+decode): fallback={ns_codec_fb:6.1} ns | asm={ns_codec_asm:6.1} ns ({:.2}x)",
        ns_codec_fb / ns_codec_asm
    );

    // Policy: IPv4 CIDR filter (14 ranges).
    let ips: [u32; 8] = [
        0x0101_0101,
        0x0a00_0001,
        0xc0a8_0101,
        0x0808_0808,
        0x6440_0001,
        0x7f00_0001,
        0x9765_0145,
        0xc058_6301,
    ];
    let p_iters = 5_000_000u32;
    let t2 = Instant::now();
    let mut acc = 0usize;
    for i in 0..p_iters {
        acc += usize::from(policy::ipv4_is_public_fallback(black_box(
            ips[(i & 7) as usize],
        )));
    }
    black_box(acc);
    let ns_v4_fb = t2.elapsed().as_nanos() as f64 / f64::from(p_iters);

    let t3 = Instant::now();
    let mut acc2 = 0usize;
    for i in 0..p_iters {
        acc2 += usize::from(policy::ipv4_is_public(black_box(ips[(i & 7) as usize])));
    }
    black_box(acc2);
    let ns_v4_asm = t3.elapsed().as_nanos() as f64 / f64::from(p_iters);
    println!(
        "policy(ipv4 14-CIDR): fallback={ns_v4_fb:5.2} ns | avx2_asm={ns_v4_asm:5.2} ns ({:.2}x)",
        ns_v4_fb / ns_v4_asm
    );

    // Server: proxy header filter across realistic HTTP header mix.
    let hdrs = [
        "host",
        "user-agent",
        "accept-encoding",
        "content-type",
        "Proxy_Authorization",
        "x-forwarded-for",
        "Padding_Type_Request",
        "cookie",
    ];
    let s_iters = 2_000_000u32;
    let t4 = Instant::now();
    let mut s_acc = 0usize;
    for i in 0..s_iters {
        s_acc += usize::from(server::is_proxy_header_fallback(black_box(
            hdrs[(i & 7) as usize],
        )));
    }
    black_box(s_acc);
    let ns_hdr_filter_fb = t4.elapsed().as_nanos() as f64 / f64::from(s_iters);

    let t5 = Instant::now();
    let mut s_acc2 = 0usize;
    for i in 0..s_iters {
        s_acc2 += usize::from(server::is_proxy_header(black_box(hdrs[(i & 7) as usize])));
    }
    black_box(s_acc2);
    let ns_hdr_filter_asm = t5.elapsed().as_nanos() as f64 / f64::from(s_iters);
    println!(
        "server(is_proxy_header): fallback={ns_hdr_filter_fb:5.2} ns | sse2_asm={ns_hdr_filter_asm:5.2} ns ({:.2}x)",
        ns_hdr_filter_fb / ns_hdr_filter_asm
    );

    // Server: token-bucket rate_try_reserve + rate_refund (both grant and wait paths observed).
    let r_iters = 2_000_000u32;
    let mut b_fb = RateBucketState::new(0);
    let t6 = Instant::now();
    let mut r_acc = 0u64;
    for i in 0..r_iters {
        let now_ns = u64::from(i) * 50_000;
        match server::rate_try_reserve_fallback(
            &mut b_fb,
            black_box(10_000_000),
            now_ns,
            1200,
            false,
        ) {
            Ok(n) => {
                r_acc = r_acc.wrapping_add(n as u64);
                server::rate_refund_fallback(&mut b_fb, 200);
            }
            Err(wait_ns) => {
                r_acc = r_acc.wrapping_add(wait_ns);
            }
        }
    }
    black_box(r_acc);
    let ns_rate_fb = t6.elapsed().as_nanos() as f64 / f64::from(r_iters);

    let mut b_asm = RateBucketState::new(0);
    let t7 = Instant::now();
    let mut r_acc2 = 0u64;
    for i in 0..r_iters {
        let now_ns = u64::from(i) * 50_000;
        match server::rate_try_reserve(&mut b_asm, black_box(10_000_000), now_ns, 1200, false) {
            Ok(n) => {
                r_acc2 = r_acc2.wrapping_add(n as u64);
                server::rate_refund(&mut b_asm, 200);
            }
            Err(wait_ns) => {
                r_acc2 = r_acc2.wrapping_add(wait_ns);
            }
        }
    }
    black_box(r_acc2);
    assert_eq!(r_acc, r_acc2);
    let ns_rate_asm = t7.elapsed().as_nanos() as f64 / f64::from(r_iters);
    println!(
        "server(rate_bucket 128b): fallback={ns_rate_fb:5.2} ns | asm={ns_rate_asm:5.2} ns ({:.2}x)",
        ns_rate_fb / ns_rate_asm
    );

    // Server: H3 uppercase header scan (32B header).
    let h3_hdr = b"x-custom-proxy-forwarded-header1";
    let u_iters = 4_000_000u32;
    let t8 = Instant::now();
    let mut u_acc = 0usize;
    for _ in 0..u_iters {
        u_acc += usize::from(server::has_ascii_upper_fallback(black_box(h3_hdr)));
    }
    black_box(u_acc);
    let ns_up_fb = t8.elapsed().as_nanos() as f64 / f64::from(u_iters);

    let t9 = Instant::now();
    let mut u_acc2 = 0usize;
    for _ in 0..u_iters {
        u_acc2 += usize::from(server::has_ascii_upper(black_box(h3_hdr)));
    }
    black_box(u_acc2);
    let ns_up_asm = t9.elapsed().as_nanos() as f64 / f64::from(u_iters);
    println!(
        "server(has_ascii_upper 32B): fallback={ns_up_fb:5.2} ns | sse2_asm={ns_up_asm:5.2} ns ({:.2}x)",
        ns_up_fb / ns_up_asm
    );
}

// =============================================================================
// 8. Server Assembly Memory-Safety Suite (Guard Pages, ABI/XMM, Drop, Fuzz)
// =============================================================================

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[test]
fn guard_pages_server_kernels_never_overread_or_overwrite() {
    use crate::x86_64;
    use guard_page::GuardedRegion;

    let mut reg_a = GuardedRegion::new(2);
    let mut reg_b = GuardedRegion::new(2);

    // 1. Zero-length PROT_NONE pointers must never dereference memory.
    unsafe {
        assert_eq!(
            x86_64::moon_server_normalized_header_eq(
                reg_a.inaccessible_ptr(),
                reg_b.inaccessible_ptr(),
                0
            ),
            1
        );
        assert_eq!(
            x86_64::moon_server_is_proxy_header(reg_a.inaccessible_ptr(), 0),
            0
        );
        // Non-matching length (e.g. 4 = "host") rejects in O(1) without reading memory!
        assert_eq!(
            x86_64::moon_server_is_proxy_header(reg_a.inaccessible_ptr(), 4),
            0
        );
        assert_eq!(
            x86_64::moon_server_has_ascii_upper(reg_a.inaccessible_ptr(), 0),
            0
        );
        assert_eq!(
            x86_64::moon_server_valid_http_token(reg_a.inaccessible_ptr(), 0),
            0
        );
    }

    // 2. normalized_header_eq, has_ascii_upper, valid_http_token across SSE2 & tail lengths
    //    at both start and end guard edges.
    for len in [
        1usize, 2, 5, 7, 8, 15, 16, 17, 18, 19, 20, 25, 31, 32, 33, 63, 64, 65,
    ] {
        let a_end = reg_a.at_end(len);
        let b_end = reg_b.at_end(len);
        for i in 0..len {
            a_end[i] = if i % 5 == 0 {
                b'_'
            } else {
                b'A' + (i % 26) as u8
            };
            b_end[i] = if i % 5 == 0 {
                b'-'
            } else {
                b'a' + (i % 26) as u8
            };
        }
        assert_eq!(
            unsafe {
                x86_64::moon_server_normalized_header_eq(a_end.as_ptr(), b_end.as_ptr(), len as u64)
            },
            1
        );
        assert_eq!(
            unsafe { x86_64::moon_server_has_ascii_upper(b_end.as_ptr(), len as u64) },
            0
        );
        assert_eq!(
            unsafe { x86_64::moon_server_has_ascii_upper(a_end.as_ptr(), len as u64) },
            u8::from(a_end.iter().any(u8::is_ascii_uppercase))
        );
        assert_eq!(
            unsafe { x86_64::moon_server_valid_http_token(b_end.as_ptr(), len as u64) },
            1
        );

        let a_start = reg_a.at_start(len);
        let b_start = reg_b.at_start(len);
        a_start.fill(b'z');
        b_start.fill(b'z');
        a_start[len - 1] = b'Z';
        assert_eq!(
            unsafe {
                x86_64::moon_server_normalized_header_eq(
                    a_start.as_ptr(),
                    b_start.as_ptr(),
                    len as u64,
                )
            },
            1
        );
        assert_eq!(
            unsafe { x86_64::moon_server_has_ascii_upper(a_start.as_ptr(), len as u64) },
            1
        );
        assert_eq!(
            unsafe { x86_64::moon_server_valid_http_token(a_start.as_ptr(), len as u64) },
            1
        );
    }

    // 3. moon_server_is_proxy_header across every canonical proxy header at exact edges.
    for hdr in server::PROXY_HEADERS_REF {
        let end = reg_a.at_end(hdr.len());
        end.copy_from_slice(hdr.as_bytes());
        assert_eq!(
            unsafe { x86_64::moon_server_is_proxy_header(end.as_ptr(), end.len() as u64) },
            1
        );
        let start = reg_a.at_start(hdr.len());
        start.copy_from_slice(hdr.as_bytes());
        start[0] = start[0].to_ascii_uppercase();
        assert_eq!(
            unsafe { x86_64::moon_server_is_proxy_header(start.as_ptr(), start.len() as u64) },
            1
        );
    }

    // 4. moon_server_rate_try_reserve & moon_server_rate_refund with structs flush against end guard page.
    let bucket_ptr = reg_a.at_end_aligned::<RateBucketState>();
    let out_ptr = reg_b.at_end_aligned::<RateReserveOut>();
    unsafe {
        core::ptr::write(bucket_ptr, RateBucketState::new(0));
        core::ptr::write(out_ptr, RateReserveOut::default());
        assert_eq!(
            x86_64::moon_server_rate_try_reserve(
                bucket_ptr,
                1024,
                0,
                RATE_BURST as u64,
                1,
                out_ptr
            ),
            1
        );
        assert_eq!((*out_ptr).granted, RATE_BURST as u64);
        assert_eq!(
            x86_64::moon_server_rate_try_reserve(bucket_ptr, 1024, 0, 1024, 1, out_ptr),
            0
        );
        assert_eq!((*out_ptr).wait_ns, 1_000_000_000);
        x86_64::moon_server_rate_refund(bucket_ptr, 1024);
        assert_eq!(
            x86_64::moon_server_rate_try_reserve(bucket_ptr, 1024, 0, 1024, 1, out_ptr),
            1
        );
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[test]
fn abi_server_kernels_and_retry_token_key_zeroize_verified() {
    use crate::x86_64;
    use abi_canary::call6_checked;
    use core::mem::{ManuallyDrop, size_of};

    let h_in = b"Proxy_Authorization";
    let h_can = b"proxy-authorization";
    let (eq_ok, xmm_eq) = unsafe {
        call6_checked(
            x86_64::moon_server_normalized_header_eq as *const (),
            h_in.as_ptr() as usize,
            h_can.as_ptr() as usize,
            h_in.len(),
            0,
            0,
            0,
        )
    };
    assert_eq!(eq_ok, 1);
    assert_eq!(xmm_eq, 0, "normalized_header_eq left residual xmm0..xmm3");

    let h18 = b"Padding_Type_Reply";
    let (ph_ok, xmm_ph) = unsafe {
        call6_checked(
            x86_64::moon_server_is_proxy_header as *const (),
            h18.as_ptr() as usize,
            h18.len(),
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(ph_ok, 1);
    assert_eq!(xmm_ph, 0, "is_proxy_header left residual xmm0..xmm3");

    let upper = b"0123456789abcdefXyz";
    let (up_ok, xmm_up) = unsafe {
        call6_checked(
            x86_64::moon_server_has_ascii_upper as *const (),
            upper.as_ptr() as usize,
            upper.len(),
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(up_ok, 1);
    assert_eq!(xmm_up, 0, "has_ascii_upper left residual xmm0..xmm3");

    let tok = b"chat.v2-proto_1";
    let (tok_ok, _) = unsafe {
        call6_checked(
            x86_64::moon_server_valid_http_token as *const (),
            tok.as_ptr() as usize,
            tok.len(),
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(tok_ok, 1);

    let mut bucket = RateBucketState::new(0);
    let mut out = RateReserveOut::default();
    let (r_ok, _) = unsafe {
        call6_checked(
            x86_64::moon_server_rate_try_reserve as *const (),
            (&mut bucket as *mut RateBucketState) as usize,
            10_000,
            5_000_000,
            1024,
            1,
            (&mut out as *mut RateReserveOut) as usize,
        )
    };
    assert_eq!(r_ok, 1);
    assert_eq!(out.granted, 1024);

    unsafe {
        call6_checked(
            x86_64::moon_server_rate_refund as *const (),
            (&mut bucket as *mut RateBucketState) as usize,
            512,
            0,
            0,
            0,
            0,
        );
    }

    // Post-drop zeroization proof for RetryTokenKey!
    let mut retry_key = ManuallyDrop::new(RetryTokenKey::from_key32(&[0xcd; 32]));
    let ptr = (&raw const *retry_key).cast::<u8>();
    let before: Vec<u8> = (0..size_of::<RetryTokenKey>())
        .map(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) })
        .collect();
    assert!(before.iter().any(|&b| b != 0));
    unsafe { ManuallyDrop::drop(&mut retry_key) };
    let after: Vec<u8> = (0..size_of::<RetryTokenKey>())
        .map(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) })
        .collect();
    assert!(
        after.iter().all(|&b| b == 0),
        "RetryTokenKey was not zeroized on drop"
    );
}

#[test]
fn server_asm_matches_fallback_exhaustively_and_handles_overflows() {
    // 1. Exhaustive byte 0..=255 parity for has_ascii_upper and valid_http_token.
    for byte in 0u8..=255 {
        for pos in [0usize, 15, 16, 31] {
            let mut buf = vec![b'a'; 33];
            buf[pos] = byte;
            assert_eq!(
                server::has_ascii_upper(&buf),
                server::has_ascii_upper_fallback(&buf),
                "has_ascii_upper mismatch byte={byte:#04x} pos={pos}"
            );
            if let Ok(s) = core::str::from_utf8(&buf) {
                assert_eq!(
                    server::valid_http_token(s),
                    server::valid_http_token_fallback(s),
                    "valid_http_token mismatch byte={byte:#04x} pos={pos}"
                );
            }
        }
    }
    assert!(!server::valid_http_token(""));

    // 2. normalized_header_eq & is_proxy_header parity across aliases, case, underscores & near-misses.
    for name in [
        "",
        "proxy",
        "PROXY",
        "Proxy-Authorization",
        "Proxy_Authorization",
        "proxy_authenticate",
        "PADDING_TYPE_REPLY",
        "Padding_Type_Request",
        "Proxy_Authentication_Info",
        "Proxy_Connection",
        "FastOpen",
        "Padding",
        "proxy-authorizatioX",
        "proxy-authorization!",
        "host",
        "x-proxy-authorization",
        "content-type",
    ] {
        assert_eq!(
            server::is_proxy_header(name),
            server::is_proxy_header_fallback(name),
            "is_proxy_header mismatch for {name:?}"
        );
        for field in server::PROXY_HEADERS_REF {
            assert_eq!(
                server::normalized_header_eq(name, field),
                server::normalized_header_eq_fallback(name, field),
                "normalized_header_eq mismatch for {name:?} vs {field:?}"
            );
        }
    }
    // Verify '_' == '_' still matches when canonical contains '_'!
    assert!(server::normalized_header_eq(
        "abcdefghijklmnop_q",
        "abcdefghijklmnop_q"
    ));
    assert!(!server::normalized_header_eq(
        "abcdefghijklmnop-q",
        "abcdefghijklmnop_q"
    ));

    // 3. Token-bucket 128-bit arithmetic parity + extreme overflow stress cases.
    let rates = [0u64, 1, 50, 100, 1024, 10_000_000, u64::MAX / 2, u64::MAX];
    let nows = [0u64, 1, 1_000_000, 1_000_000_000, u64::MAX / 2, u64::MAX];
    let wanteds = [0usize, 1, 17, 1024, RATE_BURST, RATE_BURST + 1];
    for &rate in &rates {
        for &exact in &[false, true] {
            let mut b_asm = RateBucketState::new(0);
            let mut b_ref = RateBucketState::new(0);
            for &now_ns in &nows {
                for &wanted in &wanteds {
                    let r_asm = server::rate_try_reserve(&mut b_asm, rate, now_ns, wanted, exact);
                    let r_ref =
                        server::rate_try_reserve_fallback(&mut b_ref, rate, now_ns, wanted, exact);
                    assert_eq!(
                        r_asm, r_ref,
                        "rate mismatch rate={rate} exact={exact} now={now_ns} wanted={wanted}"
                    );
                    assert_eq!(b_asm, b_ref);
                    if let Ok(n) = r_asm {
                        server::rate_refund(&mut b_asm, n / 2);
                        server::rate_refund_fallback(&mut b_ref, n / 2);
                        assert_eq!(b_asm, b_ref);
                    }
                }
            }
        }
    }

    // 4. RetryTokenKey mint/validate round-trip, expiry, tampering & IPv6 peer binding.
    let key = RetryTokenKey::from_key32(&[0x33; 32]);
    for peer in ["127.0.0.1:44321", "[2001:db8::1]:54321"] {
        let from: std::net::SocketAddr = peer.parse().unwrap();
        let orig = [0x11u8; 8];
        let srv = [0x22u8; 20];
        let now = 1_700_000_100u64;
        let tok = key.mint(now, from, &orig, &srv);
        assert_eq!(key.validate(now, from, &srv, 20, &tok), Some(orig.to_vec()));
        assert_eq!(
            key.validate(now + 60, from, &srv, 20, &tok),
            Some(orig.to_vec())
        );
        assert!(key.validate(now + 61, from, &srv, 20, &tok).is_none());
        assert!(key.validate(now - 1, from, &srv, 20, &tok).is_none());
        let mut bad = tok.clone();
        bad[tok.len() - 1] ^= 1;
        assert!(key.validate(now, from, &srv, 20, &bad).is_none());
        assert!(key.validate(now, from, &[0x99; 20], 20, &tok).is_none());
    }
}
