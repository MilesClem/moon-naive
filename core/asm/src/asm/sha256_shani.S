// Intel/AMD SHA-NI (sha256rnds2, sha256msg1, sha256msg2) SHA-256 kernels.
// Requires CPUID: sha + sse4.1 + ssse3.
// Zero stack spills, full register scrubbing on exit.

.text

// Macro: 4 SHA-NI rounds using \m0 as the current 4-word message quad,
// while updating earlier/current schedule quads.
// Registers:
//   xmm0 = implicit WK pair
//   xmm1 = STATE0 [A, B, E, F]
//   xmm2 = STATE1 [C, D, G, H]
//   xmm3..xmm6 = MSG0..MSG3
//   xmm7 = TMP
//   rax = &moon_auth_k256
.macro SHANI_4ROUNDS msg, k_off
    movdqa xmm0, \msg
    paddd xmm0, [rax + \k_off]
    sha256rnds2 xmm2, xmm1
    pshufd xmm0, xmm0, 0x0e
    sha256rnds2 xmm1, xmm2
.endm

// Advance \m0 = [W_t .. W_(t+3)] from (\m0, \m1, \m2, \m3).
.macro SHANI_MSG_NEXT m0, m1, m2, m3
    sha256msg1 \m0, \m1
    movdqa xmm7, \m3
    palignr xmm7, \m2, 4
    paddd \m0, xmm7
    sha256msg2 \m0, \m3
.endm

// void moon_auth_sha256_blocks_shani(uint32_t* state [rdi], const uint8_t* blocks [rsi], size_t num_blocks [rdx])
.p2align 4
.globl moon_auth_sha256_blocks_shani
.type moon_auth_sha256_blocks_shani, @function
moon_auth_sha256_blocks_shani:
    test rdx, rdx
    jz .Lshani_empty

    lea rax, [rip + moon_auth_k256]
    movdqa xmm10, [rip + moon_auth_shuf_bswap32]

    // Load state[0..8] = [A, B, C, D, E, F, G, H] into:
    //   xmm1 = STATE0 = [A, B, E, F] (lane 3..0)
    //   xmm2 = STATE1 = [C, D, G, H] (lane 3..0)
    movdqu xmm8, [rdi]              // [D, C, B, A]
    movdqu xmm9, [rdi + 16]         // [H, G, F, E]
    pshufd xmm8, xmm8, 0xb1         // [C, D, A, B]
    pshufd xmm9, xmm9, 0x1b         // [E, F, G, H]
    movdqa xmm1, xmm8
    palignr xmm1, xmm9, 8           // [A, B, E, F]
    pblendw xmm9, xmm8, 0xf0        // [C, D, G, H]
    movdqa xmm2, xmm9

.Lshani_block_loop:
    movdqa xmm8, xmm1               // save ABEF
    movdqa xmm9, xmm2               // save CDGH

    // Load 64-byte block and big-endian swap into MSG0..MSG3.
    movdqu xmm3, [rsi]
    pshufb xmm3, xmm10
    movdqu xmm4, [rsi + 16]
    pshufb xmm4, xmm10
    movdqu xmm5, [rsi + 32]
    pshufb xmm5, xmm10
    movdqu xmm6, [rsi + 48]
    pshufb xmm6, xmm10

    // Rounds 0..15 (and expand 16..31 interleaved).
    SHANI_4ROUNDS xmm3, 0
    SHANI_4ROUNDS xmm4, 16
    SHANI_4ROUNDS xmm5, 32
    SHANI_4ROUNDS xmm6, 48

    // Rounds 16..31
    SHANI_MSG_NEXT xmm3, xmm4, xmm5, xmm6
    SHANI_4ROUNDS xmm3, 64
    SHANI_MSG_NEXT xmm4, xmm5, xmm6, xmm3
    SHANI_4ROUNDS xmm4, 80
    SHANI_MSG_NEXT xmm5, xmm6, xmm3, xmm4
    SHANI_4ROUNDS xmm5, 96
    SHANI_MSG_NEXT xmm6, xmm3, xmm4, xmm5
    SHANI_4ROUNDS xmm6, 112

    // Rounds 32..47
    SHANI_MSG_NEXT xmm3, xmm4, xmm5, xmm6
    SHANI_4ROUNDS xmm3, 128
    SHANI_MSG_NEXT xmm4, xmm5, xmm6, xmm3
    SHANI_4ROUNDS xmm4, 144
    SHANI_MSG_NEXT xmm5, xmm6, xmm3, xmm4
    SHANI_4ROUNDS xmm5, 160
    SHANI_MSG_NEXT xmm6, xmm3, xmm4, xmm5
    SHANI_4ROUNDS xmm6, 176

    // Rounds 48..63
    SHANI_MSG_NEXT xmm3, xmm4, xmm5, xmm6
    SHANI_4ROUNDS xmm3, 192
    SHANI_MSG_NEXT xmm4, xmm5, xmm6, xmm3
    SHANI_4ROUNDS xmm4, 208
    SHANI_MSG_NEXT xmm5, xmm6, xmm3, xmm4
    SHANI_4ROUNDS xmm5, 224
    SHANI_MSG_NEXT xmm6, xmm3, xmm4, xmm5
    SHANI_4ROUNDS xmm6, 240

    paddd xmm1, xmm8
    paddd xmm2, xmm9

    add rsi, 64
    dec rdx
    jnz .Lshani_block_loop

    // Unpack STATE0 [A, B, E, F] and STATE1 [C, D, G, H] back to state[0..8].
    pshufd xmm1, xmm1, 0x1b         // [F, E, B, A]
    pshufd xmm2, xmm2, 0xb1         // [D, C, H, G]
    movdqa xmm7, xmm1
    pblendw xmm1, xmm2, 0xf0        // [D, C, B, A]
    palignr xmm2, xmm7, 8           // [H, G, F, E]
    movdqu [rdi], xmm1
    movdqu [rdi + 16], xmm2

    // Scrub registers.
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8
    pxor xmm9, xmm9
.Lshani_empty:
    ret
.size moon_auth_sha256_blocks_shani, .-moon_auth_sha256_blocks_shani
