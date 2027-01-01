// Common read-only constants, memory scrubbing, branchless SSE2 constant-time
// equality, and SSSE3 register-only 58-byte mona/Rupin header encode/decode.
//
// Included into Rust via core::arch::global_asm! (Intel syntax, Linux SysV ABI).

.section .rodata
.balign 64
.globl moon_auth_k256
moon_auth_k256:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

.balign 16
.globl moon_auth_shuf_bswap32
moon_auth_shuf_bswap32:
    .byte 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12

// SSSE3 Base64 encode constants.
.balign 16
moon_b64_enc_shuf:
    .byte 1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10
moon_b64_enc_mask0:
    .long 0x0fc0fc00, 0x0fc0fc00, 0x0fc0fc00, 0x0fc0fc00
moon_b64_enc_mul0:
    .word 0x0040, 0x0400, 0x0040, 0x0400, 0x0040, 0x0400, 0x0040, 0x0400
moon_b64_enc_mask1:
    .long 0x003f03f0, 0x003f03f0, 0x003f03f0, 0x003f03f0
moon_b64_enc_mul1:
    .word 0x0010, 0x0100, 0x0010, 0x0100, 0x0010, 0x0100, 0x0010, 0x0100
moon_b64_enc_51:
    .byte 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51
moon_b64_enc_26:
    .byte 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26
moon_b64_enc_13:
    .byte 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13
moon_b64_enc_lut:
    .byte 71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0

// SSSE3 Base64 decode constants (Mula-Lemire exact 256-byte validation).
.balign 16
moon_b64_dec_0f:
    .byte 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f
    .byte 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f
moon_b64_dec_slash:
    .byte 0x2f, 0x2f, 0x2f, 0x2f, 0x2f, 0x2f, 0x2f, 0x2f
    .byte 0x2f, 0x2f, 0x2f, 0x2f, 0x2f, 0x2f, 0x2f, 0x2f
moon_b64_dec_hi_lut:
    .byte 0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x10
    .byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01
moon_b64_dec_lo_lut:
    .byte 0x0b, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03
    .byte 0x03, 0x03, 0x07, 0x15, 0x17, 0x17, 0x17, 0x15
moon_b64_dec_shift_lut:
    .byte 0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0
moon_b64_dec_m1:
    .byte 0x40, 0x01, 0x40, 0x01, 0x40, 0x01, 0x40, 0x01
    .byte 0x40, 0x01, 0x40, 0x01, 0x40, 0x01, 0x40, 0x01
moon_b64_dec_m2:
    .word 0x1000, 0x0001, 0x1000, 0x0001, 0x1000, 0x0001, 0x1000, 0x0001
moon_b64_dec_pack:
    .byte 2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, 0x80, 0x80, 0x80, 0x80

// Prefix check constants for "moon-naive " (11 bytes) + "." at byte 13.
.balign 16
moon_hdr_lower_mask:
    .byte 0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20
    .byte 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
moon_hdr_expected:
    .ascii "moon-naive "
    .byte 0x00, 0x00, '.', 0x00, 0x00
moon_hdr_cmp_mask:
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0x00, 0x00, 0xff, 0x00, 0x00
moon_hex_lower:
    .ascii "0123456789abcdef"

.text

// void moon_auth_zeroize(uint8_t* ptr [rdi], size_t len [rsi])
.p2align 4
.globl moon_auth_zeroize
.type moon_auth_zeroize, @function
moon_auth_zeroize:
    xor eax, eax
    mov rcx, rsi
    rep stosb
    ret
.size moon_auth_zeroize, .-moon_auth_zeroize

// uint8_t moon_auth_ct_eq_32_sse2(const uint8_t* a [rdi], const uint8_t* b [rsi])
// Returns 1 if equal, 0 otherwise. Zero secret-dependent branches.
.p2align 4
.globl moon_auth_ct_eq_32_sse2
.type moon_auth_ct_eq_32_sse2, @function
moon_auth_ct_eq_32_sse2:
    movdqu xmm0, [rdi]
    movdqu xmm1, [rsi]
    pxor xmm0, xmm1
    movdqu xmm2, [rdi + 16]
    movdqu xmm3, [rsi + 16]
    pxor xmm2, xmm3
    por xmm0, xmm2
    pxor xmm4, xmm4
    pcmpeqb xmm0, xmm4
    pmovmskb eax, xmm0
    cmp eax, 0xffff
    sete al
    movzx eax, al
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    ret
.size moon_auth_ct_eq_32_sse2, .-moon_auth_ct_eq_32_sse2

// Helper macro: encode 12 bytes in xmm0 into 16 Base64 ASCII bytes in xmm0.
// Clobbers xmm1, xmm2, xmm3. Preserves xmm4..xmm12 constants.
// Expected constant registers:
//   xmm4 = moon_b64_enc_shuf
//   xmm5 = moon_b64_enc_mask0
//   xmm6 = moon_b64_enc_mul0
//   xmm7 = moon_b64_enc_mask1
//   xmm8 = moon_b64_enc_mul1
//   xmm9 = moon_b64_enc_51
//   xmm10 = moon_b64_enc_26
//   xmm11 = moon_b64_enc_13
//   xmm12 = moon_b64_enc_lut
.macro MOON_B64_ENC_12_TO_16
    pshufb xmm0, xmm4
    movdqa xmm1, xmm0
    pand xmm0, xmm5
    pmulhuw xmm0, xmm6
    pand xmm1, xmm7
    pmullw xmm1, xmm8
    por xmm0, xmm1
    movdqa xmm1, xmm0
    psubusb xmm1, xmm9
    movdqa xmm2, xmm10
    pcmpgtb xmm2, xmm0
    pand xmm2, xmm11
    por xmm1, xmm2
    movdqa xmm3, xmm12
    pshufb xmm3, xmm1
    paddb xmm0, xmm3
.endm

// void moon_auth_format_header_ssse3(uint8_t bits [edi], const uint8_t* mac32 [rsi], uint8_t* out58 [rdx])
.p2align 4
.globl moon_auth_format_header_ssse3
.type moon_auth_format_header_ssse3, @function
moon_auth_format_header_ssse3:
    // Write "moon-naive " (11 bytes) + lowercase hex (2 bytes) + '.' (1 byte).
    mov rax, 0x69616e2d6e6f6f6d     // "moon-nai" little-endian
    mov [rdx], rax
    mov dword ptr [rdx + 8], 0x00206576 // "ve \0"
    lea rcx, [rip + moon_hex_lower]
    movzx eax, dil
    shr eax, 4
    mov al, [rcx + rax]
    mov [rdx + 11], al
    movzx eax, dil
    and eax, 0x0f
    mov al, [rcx + rax]
    mov [rdx + 12], al
    mov byte ptr [rdx + 13], '.'

    // Load SSSE3 encode constants.
    movdqa xmm4,  [rip + moon_b64_enc_shuf]
    movdqa xmm5,  [rip + moon_b64_enc_mask0]
    movdqa xmm6,  [rip + moon_b64_enc_mul0]
    movdqa xmm7,  [rip + moon_b64_enc_mask1]
    movdqa xmm8,  [rip + moon_b64_enc_mul1]
    movdqa xmm9,  [rip + moon_b64_enc_51]
    movdqa xmm10, [rip + moon_b64_enc_26]
    movdqa xmm11, [rip + moon_b64_enc_13]
    movdqa xmm12, [rip + moon_b64_enc_lut]

    // Chunk 0: bytes 0..12 -> out[14..30]
    movdqu xmm0, [rsi]
    MOON_B64_ENC_12_TO_16
    movdqu [rdx + 14], xmm0

    // Chunk 1: bytes 12..24 -> out[30..46]
    movdqu xmm0, [rsi + 12]
    MOON_B64_ENC_12_TO_16
    movdqu [rdx + 30], xmm0

    // Chunk 2: bytes 24..32 (zero-extended in xmm0) -> 11 chars + '='
    movq xmm0, [rsi + 24]
    MOON_B64_ENC_12_TO_16
    movq [rdx + 46], xmm0
    psrldq xmm0, 8
    movd eax, xmm0
    mov [rdx + 54], ax
    shr eax, 16
    mov [rdx + 56], al
    mov byte ptr [rdx + 57], '='

    // Scrub secret-derived registers.
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    xor eax, eax
    ret
.size moon_auth_format_header_ssse3, .-moon_auth_format_header_ssse3

// Helper macro: validate and decode 16 Base64 ASCII bytes in xmm0 into 12 bytes
// in xmm0[0..12], accumulating any invalid byte flags into xmm15.
// Expected constant registers:
//   xmm4 = moon_b64_dec_0f
//   xmm5 = moon_b64_dec_slash
//   xmm6 = moon_b64_dec_hi_lut
//   xmm7 = moon_b64_dec_lo_lut
//   xmm8 = moon_b64_dec_shift_lut
//   xmm9 = moon_b64_dec_m1
//   xmm10 = moon_b64_dec_m2
//   xmm11 = moon_b64_dec_pack
.macro MOON_B64_DEC_16_TO_12
    movdqa xmm1, xmm0
    psrld xmm1, 4
    pand xmm1, xmm4             // hi = (c >> 4) & 0x0f
    movdqa xmm2, xmm0
    pand xmm2, xmm4             // lo = c & 0x0f

    movdqa xmm3, xmm6
    pshufb xmm3, xmm1           // hi_lut[hi]
    movdqa xmm12, xmm7
    pshufb xmm12, xmm2          // lo_lut[lo]
    pand xmm3, xmm12
    por xmm15, xmm3             // accumulate error mask

    movdqa xmm2, xmm0
    pcmpeqb xmm2, xmm5          // 0xff where c == '/', else 0
    paddb xmm1, xmm2            // hi - 1 for '/', hi otherwise
    movdqa xmm3, xmm8
    pshufb xmm3, xmm1           // offset LUT
    paddb xmm0, xmm3            // sextets 0..63

    pmaddubsw xmm0, xmm9
    pmaddwd xmm0, xmm10
    pshufb xmm0, xmm11
.endm

// uint8_t moon_auth_parse_header_ssse3(const uint8_t* hdr58 [rdi], uint8_t* out_bits [rsi], uint8_t* out_mac32 [rdx])
// Returns 1 on valid canonical 58-byte Rupin header, 0 otherwise.
.p2align 4
.globl moon_auth_parse_header_ssse3
.type moon_auth_parse_header_ssse3, @function
moon_auth_parse_header_ssse3:
    // 1. Verify "moon-naive " (ASCII case-insensitive) and '.' at byte 13, '=' at byte 57.
    movdqu xmm0, [rdi]
    por xmm0, [rip + moon_hdr_lower_mask]
    pxor xmm0, [rip + moon_hdr_expected]
    pand xmm0, [rip + moon_hdr_cmp_mask]
    pxor xmm1, xmm1
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp eax, 0xffff
    jne .Lparse_fail
    cmp byte ptr [rdi + 57], '='
    jne .Lparse_fail

    // 2. Parse 2 strict lowercase hex digits at [rdi + 11] and [rdi + 12].
    movzx eax, byte ptr [rdi + 11]
    lea r8d, [rax - '0']
    cmp r8d, 9
    jbe .Lhex_hi_ok
    lea r8d, [rax - 'a']
    cmp r8d, 5
    ja .Lparse_fail
    add r8d, 10
.Lhex_hi_ok:
    movzx eax, byte ptr [rdi + 12]
    lea r9d, [rax - '0']
    cmp r9d, 9
    jbe .Lhex_lo_ok
    lea r9d, [rax - 'a']
    cmp r9d, 5
    ja .Lparse_fail
    add r9d, 10
.Lhex_lo_ok:
    shl r8d, 4
    or r8d, r9d

    // 3. Load SSSE3 decode constants.
    movdqa xmm4,  [rip + moon_b64_dec_0f]
    movdqa xmm5,  [rip + moon_b64_dec_slash]
    movdqa xmm6,  [rip + moon_b64_dec_hi_lut]
    movdqa xmm7,  [rip + moon_b64_dec_lo_lut]
    movdqa xmm8,  [rip + moon_b64_dec_shift_lut]
    movdqa xmm9,  [rip + moon_b64_dec_m1]
    movdqa xmm10, [rip + moon_b64_dec_m2]
    movdqa xmm11, [rip + moon_b64_dec_pack]
    pxor xmm15, xmm15

    // Chunk 0: hdr[14..30] (16 chars) -> out_mac[0..12]
    movdqu xmm0, [rdi + 14]
    MOON_B64_DEC_16_TO_12
    movdqa xmm13, xmm0          // hold first 12 bytes in xmm13

    // Chunk 1: hdr[30..46] (16 chars) -> out_mac[12..24]
    movdqu xmm0, [rdi + 30]
    MOON_B64_DEC_16_TO_12
    movdqa xmm14, xmm0          // hold next 12 bytes in xmm14

    // Chunk 2: hdr[46..57] (11 chars) + 5x 'A' (sextet 0) -> 8 bytes + canonical check.
    // Build 16-byte register: bytes 0..7 from [rdi+46], bytes 8..10 from [rdi+54..57],
    // bytes 11..15 = 'A' (0x41).
    mov eax, 0x41414141
    shl rax, 32
    mov ecx, 0x41000000
    movzx r10d, byte ptr [rdi + 56]
    shl r10d, 16
    or ecx, r10d
    movzx r10d, word ptr [rdi + 54]
    or ecx, r10d
    or rax, rcx                 // bytes 8..15: [hdr54, hdr55, hdr56, 'A', 'A', 'A', 'A', 'A']
    movq xmm0, [rdi + 46]
    movq xmm1, rax
    punpcklqdq xmm0, xmm1

    // Decode chunk 2 (also check canonical trailing 2 bits on byte 8 of output!).
    // With lane 11 == 'A' (0), the 9th decoded byte (index 8 of xmm0 after decode)
    // is ((s10 & 0x03) << 6) | 0. Canonical RFC 4648 requires that byte == 0!
    MOON_B64_DEC_16_TO_12
    movdqa xmm1, xmm0
    psrldq xmm1, 8
    movd eax, xmm1
    test al, al
    jnz .Lparse_fail_scrub

    // Check accumulated Base64 validation errors across all 3 chunks.
    pxor xmm1, xmm1
    pcmpeqb xmm15, xmm1
    pmovmskb eax, xmm15
    cmp eax, 0xffff
    jne .Lparse_fail_scrub

    // All valid: commit bits and 32-byte MAC to output pointers.
    mov [rsi], r8b
    // Store 12 bytes from xmm13 to [rdx + 0..12]
    movq [rdx], xmm13
    psrldq xmm13, 8
    movd [rdx + 8], xmm13
    // Store 12 bytes from xmm14 to [rdx + 12..24]
    movq [rdx + 12], xmm14
    psrldq xmm14, 8
    movd [rdx + 20], xmm14
    // Store 8 bytes from xmm0 to [rdx + 24..32]
    movq [rdx + 24], xmm0

    mov eax, 1
    jmp .Lparse_done

.Lparse_fail_scrub:
    xor eax, eax
.Lparse_done:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm12, xmm12
    pxor xmm13, xmm13
    pxor xmm14, xmm14
    pxor xmm15, xmm15
    ret

.Lparse_fail:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    xor eax, eax
    ret
.size moon_auth_parse_header_ssse3, .-moon_auth_parse_header_ssse3
