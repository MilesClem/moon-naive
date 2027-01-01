// AVX2 8-way multi-buffer fixed-32-byte HMAC-SHA256 + branchless constant-time
// comparison across 8 users simultaneously.
//
// Requires CPUID: avx2.
// - Pass 1 (inner hash): uses a single pre-expanded scalar WK_inner[0..64]
//   shared by all 8 users (zero vector message schedule!).
// - Pass 2 (outer hash): consumes Pass 1's 8-lane SoA digests directly with
//   zero matrix transpose.
// - Comparison: compares all 8 users' 32-byte MACs against incoming_words[0..8]
//   branchlessly and returns an 8-bit hit mask in eax.
// - Security: wipes the entire 2048-byte stack schedule, zeroes ymm0..ymm15,
//   and runs vzeroupper before returning.

.text

// Macro: one 8-way AVX2 SHA-256 round.
// Input: ymm13 = WK[t] (broadcast or loaded for 8 lanes).
// Clobbers: ymm8..ymm12. Updates \d and overwrites \h with new_a.
.macro SHA256_ROUND_AVX2 a, b, c, d, e, f, g, h
    // S1(e) = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
    vpsrld ymm8, \e, 6
    vpslld ymm9, \e, 26
    vpxor  ymm8, ymm8, ymm9
    vpsrld ymm9, \e, 11
    vpslld ymm10, \e, 21
    vpxor  ymm8, ymm8, ymm9
    vpxor  ymm8, ymm8, ymm10
    vpsrld ymm9, \e, 25
    vpslld ymm10, \e, 7
    vpxor  ymm8, ymm8, ymm9
    vpxor  ymm8, ymm8, ymm10
    // Ch(e, f, g) = g ^ (e & (f ^ g))
    vpxor  ymm11, \f, \g
    vpand  ymm11, ymm11, \e
    vpxor  ymm11, ymm11, \g
    // temp1 = h + WK + S1(e) + Ch(e,f,g); d += temp1
    vpaddd \h, \h, ymm13
    vpaddd \h, \h, ymm8
    vpaddd \h, \h, ymm11
    vpaddd \d, \d, \h
    // S0(a) = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
    vpsrld ymm8, \a, 2
    vpslld ymm9, \a, 30
    vpxor  ymm8, ymm8, ymm9
    vpsrld ymm9, \a, 13
    vpslld ymm10, \a, 19
    vpxor  ymm8, ymm8, ymm9
    vpxor  ymm8, ymm8, ymm10
    vpsrld ymm9, \a, 22
    vpslld ymm10, \a, 10
    vpxor  ymm8, ymm8, ymm9
    vpxor  ymm8, ymm8, ymm10
    // Maj(a, b, c) = (a & (b | c)) | (b & c)
    vpor   ymm11, \b, \c
    vpand  ymm11, ymm11, \a
    vpand  ymm12, \b, \c
    vpor   ymm11, ymm11, ymm12
    // new_a = temp1 + S0(a) + Maj(a,b,c)
    vpaddd \h, \h, ymm8
    vpaddd \h, \h, ymm11
.endm

// uint8_t moon_auth_hmac32_match_8way_avx2(
//     const KeyGroup8* group [rdi],        // 32B aligned: inner[8][8] (+0), outer[8][8] (+256)
//     const uint32_t* wk_inner [rsi],      // 64 pre-expanded scalar (W[t] + K[t]) words
//     const uint32_t* incoming_words [rdx] // 8 host-endian u32 words of incoming MAC
// )
.p2align 5
.globl moon_auth_hmac32_match_8way_avx2
.type moon_auth_hmac32_match_8way_avx2, @function
moon_auth_hmac32_match_8way_avx2:
    push rbp
    mov rbp, rsp
    and rsp, -32
    sub rsp, 2048

    // =========================================================================
    // Pass 1: Inner SHA-256 across 8 users (shared scalar wk_inner[0..64]).
    // =========================================================================
    vmovdqa ymm0, [rdi + 0]
    vmovdqa ymm1, [rdi + 32]
    vmovdqa ymm2, [rdi + 64]
    vmovdqa ymm3, [rdi + 96]
    vmovdqa ymm4, [rdi + 128]
    vmovdqa ymm5, [rdi + 160]
    vmovdqa ymm6, [rdi + 192]
    vmovdqa ymm7, [rdi + 224]

    xor ecx, ecx
.Lavx2_inner_loop:
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 0]
    SHA256_ROUND_AVX2 ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 4]
    SHA256_ROUND_AVX2 ymm7, ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 8]
    SHA256_ROUND_AVX2 ymm6, ymm7, ymm0, ymm1, ymm2, ymm3, ymm4, ymm5
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 12]
    SHA256_ROUND_AVX2 ymm5, ymm6, ymm7, ymm0, ymm1, ymm2, ymm3, ymm4
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 16]
    SHA256_ROUND_AVX2 ymm4, ymm5, ymm6, ymm7, ymm0, ymm1, ymm2, ymm3
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 20]
    SHA256_ROUND_AVX2 ymm3, ymm4, ymm5, ymm6, ymm7, ymm0, ymm1, ymm2
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 24]
    SHA256_ROUND_AVX2 ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm0, ymm1
    vpbroadcastd ymm13, dword ptr [rsi + rcx + 28]
    SHA256_ROUND_AVX2 ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm0
    add rcx, 32
    cmp rcx, 256
    jne .Lavx2_inner_loop

    // Add inner midstates back and store inner digests as W_outer[0..8].
    vpaddd ymm0, ymm0, [rdi + 0]
    vpaddd ymm1, ymm1, [rdi + 32]
    vpaddd ymm2, ymm2, [rdi + 64]
    vpaddd ymm3, ymm3, [rdi + 96]
    vpaddd ymm4, ymm4, [rdi + 128]
    vpaddd ymm5, ymm5, [rdi + 160]
    vpaddd ymm6, ymm6, [rdi + 192]
    vpaddd ymm7, ymm7, [rdi + 224]

    vmovdqa [rsp + 0],   ymm0
    vmovdqa [rsp + 32],  ymm1
    vmovdqa [rsp + 64],  ymm2
    vmovdqa [rsp + 96],  ymm3
    vmovdqa [rsp + 128], ymm4
    vmovdqa [rsp + 160], ymm5
    vmovdqa [rsp + 192], ymm6
    vmovdqa [rsp + 224], ymm7

    // =========================================================================
    // Pass 2 Message Schedule: fixed 32-byte padding + W_outer[16..64] (8-way).
    // =========================================================================
    mov eax, 0x80000000
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    vmovdqa [rsp + 256], ymm8           // W[8] = 0x80000000

    vpxor ymm9, ymm9, ymm9
    vmovdqa [rsp + 288], ymm9           // W[9]  = 0
    vmovdqa [rsp + 320], ymm9           // W[10] = 0
    vmovdqa [rsp + 352], ymm9           // W[11] = 0
    vmovdqa [rsp + 384], ymm9           // W[12] = 0
    vmovdqa [rsp + 416], ymm9           // W[13] = 0
    vmovdqa [rsp + 448], ymm9           // W[14] = 0

    mov eax, 0x00000300                 // 768 bits (64B opad + 32B inner digest)
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    vmovdqa [rsp + 480], ymm8           // W[15] = 0x00000300

    mov rcx, 512                        // t = 16 -> offset 16 * 32 = 512
.Lavx2_expand_outer:
    // s0(W[t-15]) = ror(x, 7) ^ ror(x, 18) ^ (x >> 3)
    vmovdqa ymm8, [rsp + rcx - 480]     // W[t-15]
    vpsrld  ymm9, ymm8, 7
    vpslld  ymm10, ymm8, 25
    vpxor   ymm9, ymm9, ymm10
    vpsrld  ymm10, ymm8, 18
    vpslld  ymm11, ymm8, 14
    vpxor   ymm9, ymm9, ymm10
    vpxor   ymm9, ymm9, ymm11
    vpsrld  ymm10, ymm8, 3
    vpxor   ymm9, ymm9, ymm10
    vpaddd  ymm9, ymm9, [rsp + rcx - 512] // + W[t-16]
    vpaddd  ymm9, ymm9, [rsp + rcx - 224] // + W[t-7]

    // s1(W[t-2]) = ror(x, 17) ^ ror(x, 19) ^ (x >> 10)
    vmovdqa ymm8, [rsp + rcx - 64]      // W[t-2]
    vpsrld  ymm10, ymm8, 17
    vpslld  ymm11, ymm8, 15
    vpxor   ymm10, ymm10, ymm11
    vpsrld  ymm11, ymm8, 19
    vpslld  ymm12, ymm8, 13
    vpxor   ymm10, ymm10, ymm11
    vpxor   ymm10, ymm10, ymm12
    vpsrld  ymm11, ymm8, 10
    vpxor   ymm10, ymm10, ymm11

    vpaddd  ymm9, ymm9, ymm10
    vmovdqa [rsp + rcx], ymm9
    add rcx, 32
    cmp rcx, 2048
    jne .Lavx2_expand_outer

    // =========================================================================
    // Pass 2: Outer SHA-256 across 8 users.
    // =========================================================================
    vmovdqa ymm0, [rdi + 256]
    vmovdqa ymm1, [rdi + 288]
    vmovdqa ymm2, [rdi + 320]
    vmovdqa ymm3, [rdi + 352]
    vmovdqa ymm4, [rdi + 384]
    vmovdqa ymm5, [rdi + 416]
    vmovdqa ymm6, [rdi + 448]
    vmovdqa ymm7, [rdi + 480]

    lea r8, [rip + moon_auth_k256]
    xor r9d, r9d                        // K offset: 0..256 step 32
    xor r10d, r10d                      // W offset: 0..2048 step 256
.Lavx2_outer_loop:
    vpbroadcastd ymm13, dword ptr [r8 + r9 + 0]
    vpaddd ymm13, ymm13, [rsp + r10 + 0]
    SHA256_ROUND_AVX2 ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 4]
    vpaddd ymm13, ymm13, [rsp + r10 + 32]
    SHA256_ROUND_AVX2 ymm7, ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 8]
    vpaddd ymm13, ymm13, [rsp + r10 + 64]
    SHA256_ROUND_AVX2 ymm6, ymm7, ymm0, ymm1, ymm2, ymm3, ymm4, ymm5

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 12]
    vpaddd ymm13, ymm13, [rsp + r10 + 96]
    SHA256_ROUND_AVX2 ymm5, ymm6, ymm7, ymm0, ymm1, ymm2, ymm3, ymm4

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 16]
    vpaddd ymm13, ymm13, [rsp + r10 + 128]
    SHA256_ROUND_AVX2 ymm4, ymm5, ymm6, ymm7, ymm0, ymm1, ymm2, ymm3

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 20]
    vpaddd ymm13, ymm13, [rsp + r10 + 160]
    SHA256_ROUND_AVX2 ymm3, ymm4, ymm5, ymm6, ymm7, ymm0, ymm1, ymm2

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 24]
    vpaddd ymm13, ymm13, [rsp + r10 + 192]
    SHA256_ROUND_AVX2 ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm0, ymm1

    vpbroadcastd ymm13, dword ptr [r8 + r9 + 28]
    vpaddd ymm13, ymm13, [rsp + r10 + 224]
    SHA256_ROUND_AVX2 ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm0

    add r9, 32
    add r10, 256
    cmp r9, 256
    jne .Lavx2_outer_loop

    // Add outer midstates -> ymm0..ymm7 now hold 8 final MACs in SoA u32 form.
    vpaddd ymm0, ymm0, [rdi + 256]
    vpaddd ymm1, ymm1, [rdi + 288]
    vpaddd ymm2, ymm2, [rdi + 320]
    vpaddd ymm3, ymm3, [rdi + 352]
    vpaddd ymm4, ymm4, [rdi + 384]
    vpaddd ymm5, ymm5, [rdi + 416]
    vpaddd ymm6, ymm6, [rdi + 448]
    vpaddd ymm7, ymm7, [rdi + 480]

    // =========================================================================
    // Branchless 8-lane constant-time compare against incoming_words[0..8].
    // =========================================================================
    vpbroadcastd ymm8, dword ptr [rdx + 0]
    vpxor ymm8, ymm8, ymm0
    vpbroadcastd ymm9, dword ptr [rdx + 4]
    vpxor ymm9, ymm9, ymm1
    vpor  ymm8, ymm8, ymm9
    vpbroadcastd ymm9, dword ptr [rdx + 8]
    vpxor ymm9, ymm9, ymm2
    vpor  ymm8, ymm8, ymm9
    vpbroadcastd ymm9, dword ptr [rdx + 12]
    vpxor ymm9, ymm9, ymm3
    vpor  ymm8, ymm8, ymm9
    vpbroadcastd ymm9, dword ptr [rdx + 16]
    vpxor ymm9, ymm9, ymm4
    vpor  ymm8, ymm8, ymm9
    vpbroadcastd ymm9, dword ptr [rdx + 20]
    vpxor ymm9, ymm9, ymm5
    vpor  ymm8, ymm8, ymm9
    vpbroadcastd ymm9, dword ptr [rdx + 24]
    vpxor ymm9, ymm9, ymm6
    vpor  ymm8, ymm8, ymm9
    vpbroadcastd ymm9, dword ptr [rdx + 28]
    vpxor ymm9, ymm9, ymm7
    vpor  ymm8, ymm8, ymm9

    vpxor ymm9, ymm9, ymm9
    vpcmpeqd ymm8, ymm8, ymm9
    vmovmskps eax, ymm8                 // 8-bit hit bitmask in eax (bits 0..7)

    // =========================================================================
    // Explicit stack & vector register scrubbing + vzeroupper.
    // =========================================================================
    xor ecx, ecx
.Lavx2_wipe_stack:
    vmovdqa [rsp + rcx], ymm9
    vmovdqa [rsp + rcx + 32], ymm9
    vmovdqa [rsp + rcx + 64], ymm9
    vmovdqa [rsp + rcx + 96], ymm9
    add rcx, 128
    cmp rcx, 2048
    jne .Lavx2_wipe_stack

    vpxor ymm0, ymm0, ymm0
    vpxor ymm1, ymm1, ymm1
    vpxor ymm2, ymm2, ymm2
    vpxor ymm3, ymm3, ymm3
    vpxor ymm4, ymm4, ymm4
    vpxor ymm5, ymm5, ymm5
    vpxor ymm6, ymm6, ymm6
    vpxor ymm7, ymm7, ymm7
    vpxor ymm8, ymm8, ymm8
    vpxor ymm10, ymm10, ymm10
    vpxor ymm11, ymm11, ymm11
    vpxor ymm12, ymm12, ymm12
    vpxor ymm13, ymm13, ymm13
    vzeroupper

    mov rsp, rbp
    pop rbp
    ret
.size moon_auth_hmac32_match_8way_avx2, .-moon_auth_hmac32_match_8way_avx2
