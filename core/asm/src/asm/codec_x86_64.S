// x86_64 assembly implementation of the mona/Rupin record framing codec:
//   - moon_codec_padding_limit
//   - moon_codec_encode_header
//   - moon_codec_encode_frame
//   - moon_codec_decode_slice
//
// Struct layouts (must match #[repr(C)] definitions in core/asm/src/codec.rs):
//   CodecState (16 bytes, align 8):
//     +0  : u64 credit       (0..=16384)
//     +8  : u8  mode_bits    (1, 2, 5, or 6)
//     +9  : u8  records      (0..=initial)
//     +10 : [u8; 6] _pad
//
//   DecoderState (48 bytes, align 8):
//     +0  : CodecState state (16 bytes)
//     +16 : u64 payload_left
//     +24 : u64 padding_left
//     +32 : u64 used         (0..=3)
//     +40 : [u8; 3] header
//     +43 : u8  failed       (0 or 1)
//     +44 : [u8; 4] _pad
//
//   DecodeStep (24 bytes, align 8):
//     +0  : u64 consumed
//     +8  : u64 payload_off
//     +16 : u64 payload_len
//
// Protocol constants:
//   HEADER      = 3
//   MAX_PAYLOAD = 16309
//   CREDIT_MAX  = 16384 (128 * 128)
//   RATIO_SHIFT = 7     (128)

.text

// Helper macro: compute padding limit into \out_reg (u32/u64, 0..=63).
// Inputs:
//   \mode_reg   = mode_bits (u8 in low byte, zero-extended)
//   \rec_reg    = records   (u8 in low byte, zero-extended)
//   \credit_reg = credit    (u64)
//   \pay_reg    = payload   (u64)
// Clobbers: \tmp1, \tmp2.
.macro CODEC_CALC_LIMIT mode_reg, rec_reg, credit_reg, pay_reg, out_reg, tmp1, tmp2, lbl_sparse, lbl_zero, lbl_done
    // initial = (mode_bits & 1) ? 8 : 16
    mov \tmp1, 16
    mov \tmp2, 8
    test \mode_reg, 1
    cmovnz \tmp1, \tmp2             // tmp1 = initial (8 or 16)

    cmp \rec_reg, \tmp1
    jae \lbl_sparse

    // Initial phase: min(63 - records * (64 / initial), payload / 8)
    // If initial == 8, shift = 3 (records * 8); if initial == 16, shift = 2 (records * 4).
    mov \tmp2, \rec_reg
    shl \tmp2, 2
    test \mode_reg, 1
    jz 1f
    shl \tmp2, 1
1:
    mov \out_reg, 63
    sub \out_reg, \tmp2             // taper = 63 - records * step
    mov \tmp2, \pay_reg
    shr \tmp2, 3                    // payload / 8
    cmp \tmp2, \out_reg
    cmovb \out_reg, \tmp2
    jmp \lbl_done

\lbl_sparse:
    // Sparse tail requires (mode_bits & 4) != 0 and payload < 8192.
    test \mode_reg, 4
    jz \lbl_zero
    cmp \pay_reg, 8192
    jae \lbl_zero

    // max_sparse = min(31, payload / 32)
    mov \out_reg, \pay_reg
    shr \out_reg, 5
    mov \tmp2, 31
    cmp \tmp2, \out_reg
    cmovb \out_reg, \tmp2

    // avail = min(credit + payload, 16384); credit_limit = avail / 128
    // Safe from overflow because credit <= 16384 and payload < 8192.
    mov \tmp2, \credit_reg
    add \tmp2, \pay_reg
    mov \tmp1, 16384
    cmp \tmp1, \tmp2
    cmovb \tmp2, \tmp1
    shr \tmp2, 7
    cmp \tmp2, \out_reg
    cmovb \out_reg, \tmp2
    jmp \lbl_done

\lbl_zero:
    xor \out_reg, \out_reg

\lbl_done:
.endm

// uint8_t moon_codec_padding_limit(
//     uint8_t mode_bits [edi],
//     uint8_t records   [esi],
//     uint64_t credit   [rdx],
//     uint64_t payload  [rcx]
// )
.p2align 4
.globl moon_codec_padding_limit
.type moon_codec_padding_limit, @function
moon_codec_padding_limit:
    movzx edi, dil
    movzx esi, sil
    CODEC_CALC_LIMIT rdi, rsi, rdx, rcx, rax, r8, r9, .Lpl_sparse, .Lpl_zero, .Lpl_done
    ret
.size moon_codec_padding_limit, .-moon_codec_padding_limit

// int32_t moon_codec_encode_header(
//     CodecState* state [rdi],
//     uint64_t payload  [rsi],
//     uint8_t padding   [edx],
//     uint8_t* out_hdr  [rcx]
// )
// Returns:
//    0 : framed header written to out_hdr[0..3]
//    1 : raw mode (no header written)
//   -1 : padding != 0 in raw mode
//   -2 : invalid record length or padding exceeds budget
.p2align 4
.globl moon_codec_encode_header
.type moon_codec_encode_header, @function
moon_codec_encode_header:
    movzx r8d, byte ptr [rdi + 8]   // mode_bits
    movzx r9d, byte ptr [rdi + 9]   // records
    movzx edx, dl                   // padding

    // initial = (mode_bits & 1) ? 8 : 16
    mov r10d, 16
    mov r11d, 8
    test r8d, 1
    cmovnz r10d, r11d               // r10 = initial

    // Check raw mode: records == initial && (mode_bits & 4) == 0
    cmp r9d, r10d
    jne .Leh_framed
    test r8d, 4
    jnz .Leh_framed
    test edx, edx
    jnz .Leh_err_raw_pad
    mov eax, 1
    ret

.Leh_err_raw_pad:
    mov eax, -1
    ret

.Leh_framed:
    // Validate 1 <= payload <= 16309
    test rsi, rsi
    jz .Leh_err_budget
    cmp rsi, 16309
    ja .Leh_err_budget

    // Compute allowed padding limit in eax (preserve r10 = initial in r11? save credit in rax first).
    mov rax, [rdi + 0]              // credit
    push r12
    mov r12, rax                    // r12 = credit
    CODEC_CALC_LIMIT r8, r9, r12, rsi, rax, r10, r11, .Leh_sparse, .Leh_zero, .Leh_limit_done

    cmp rdx, rax
    ja .Leh_err_budget_pop

    // Recompute initial into r10d (r10 was clobbered by macro).
    mov r10d, 16
    mov r11d, 8
    test r8d, 1
    cmovnz r10d, r11d

    // credit = min(credit + payload, 16384)
    add r12, rsi
    mov eax, 16384
    cmp r12, rax
    cmova r12, rax

    // if records >= initial: credit -= padding * 128
    cmp r9d, r10d
    jb .Leh_no_spend
    mov rax, rdx
    shl rax, 7
    sub r12, rax
.Leh_no_spend:
    mov [rdi + 0], r12

    // records = min(records + 1, initial)
    lea eax, [r9d + 1]
    cmp eax, r10d
    cmova eax, r10d
    mov byte ptr [rdi + 9], al

    // Emit 3-byte big-endian header: [payload_hi, payload_lo, padding]
    mov eax, esi
    shr eax, 8
    mov byte ptr [rcx + 0], al
    mov byte ptr [rcx + 1], sil
    mov byte ptr [rcx + 2], dl

    pop r12
    xor eax, eax
    ret

.Leh_err_budget_pop:
    pop r12
.Leh_err_budget:
    mov eax, -2
    ret
.size moon_codec_encode_header, .-moon_codec_encode_header

// Helper macro: validate capacity, validate/advance CodecState, emit 3-byte
// header if framed, leaving:
//   rdi = dst pointer for payload (out + 0 or out + 3)
//   rsi = payload pointer
//   rdx = payload_len
//   rcx = padding (0 in raw mode)
//   r12 = total bytes to write (return value)
// Preserves rbx, r12, r13 (pushed by caller). Jumps to \lbl_err_* on error.
.macro CODEC_ENCODE_FRAME_PROLOGUE pfx
    push rbx
    push r12
    push r13

    movzx ecx, cl                   // padding (0..=255)
    movzx r10d, byte ptr [rdi + 8]  // mode_bits
    movzx r11d, byte ptr [rdi + 9]  // records

    // r9d temporarily free? No, r9 = out_cap. Use eax = initial (8 or 16).
    mov eax, 16
    mov ebx, 8
    test r10d, 1
    cmovnz eax, ebx                 // eax = initial

    // Check raw mode: records == initial && (mode_bits & 4) == 0
    cmp r11d, eax
    jne .L\pfx\()_framed
    test r10d, 4
    jnz .L\pfx\()_framed
    // Raw mode
    test ecx, ecx
    jnz .L\pfx\()_err_raw_pad
    cmp rdx, r9
    ja .L\pfx\()_err_cap
    mov r12, rdx                    // total = payload_len
    mov rdi, r8                     // dst = out
    jmp .L\pfx\()_copy

.L\pfx\()_framed:
    // needed = 3 + payload_len + padding (check overflow & capacity BEFORE mutating state)
    mov r12, rdx
    add r12, 3
    jc .L\pfx\()_err_cap
    add r12, rcx
    jc .L\pfx\()_err_cap
    cmp r12, r9
    ja .L\pfx\()_err_cap

    // Validate 1 <= payload_len <= 16309
    test rdx, rdx
    jz .L\pfx\()_err_budget
    cmp rdx, 16309
    ja .L\pfx\()_err_budget

    // Move initial from eax -> r9d (out_cap no longer needed).
    mov r9d, eax
    mov rbx, [rdi + 0]              // credit

    // Compute allowed padding limit into rax.
    cmp r11d, r9d
    jae .L\pfx\()_sparse

    // Initial phase: min(63 - records * (64 / initial), payload / 8)
    mov r13d, r11d
    shl r13d, 2
    test r10d, 1
    jz 1f
    shl r13d, 1
1:
    mov eax, 63
    sub eax, r13d
    mov r13, rdx
    shr r13, 3
    cmp r13, rax
    cmovb rax, r13
    jmp .L\pfx\()_lim_ok

.L\pfx\()_sparse:
    test r10d, 4
    jz .L\pfx\()_lim_zero
    cmp rdx, 8192
    jae .L\pfx\()_lim_zero
    mov rax, rdx
    shr rax, 5
    mov r13d, 31
    cmp r13, rax
    cmovb rax, r13
    mov r13, rbx
    add r13, rdx
    mov r10d, 16384
    cmovc r13, r10
    cmp r10, r13
    cmovb r13, r10
    shr r13, 7
    cmp r13, rax
    cmovb rax, r13
    jmp .L\pfx\()_lim_ok

.L\pfx\()_lim_zero:
    xor eax, eax

.L\pfx\()_lim_ok:
    cmp rcx, rax
    ja .L\pfx\()_err_budget

    // credit = min(credit + payload_len, 16384)
    mov eax, 16384
    add rbx, rdx
    cmovc rbx, rax
    cmp rbx, rax
    cmova rbx, rax

    // if records >= initial: credit -= padding * 128
    cmp r11d, r9d
    jb .L\pfx\()_no_spend
    mov rax, rcx
    shl rax, 7
    sub rbx, rax
.L\pfx\()_no_spend:
    mov [rdi + 0], rbx

    // records = min(records + 1, initial)
    lea eax, [r11d + 1]
    cmp eax, r9d
    cmova eax, r9d
    mov byte ptr [rdi + 9], al

    // Emit 3-byte big-endian header to [r8 + 0..3]
    mov eax, edx
    shr eax, 8
    mov byte ptr [r8 + 0], al
    mov byte ptr [r8 + 1], dl
    mov byte ptr [r8 + 2], cl
    lea rdi, [r8 + 3]
.endm

// int64_t moon_codec_encode_frame(
//     CodecState* state      [rdi],
//     const uint8_t* payload [rsi],
//     uint64_t payload_len   [rdx],
//     uint8_t padding        [ecx],
//     uint8_t* out           [r8],
//     uint64_t out_cap       [r9]
// )
// Baseline SSE2 (64B/16B/8B/1B) single-pass frame encoder.
// Validates capacity BEFORE mutating state or writing to `out`.
// Returns:
//   >= 0 : total bytes written
//   -1   : padding != 0 in raw mode
//   -2   : invalid record length or padding exceeds budget
//   -3   : output buffer too small
.p2align 4
.globl moon_codec_encode_frame
.type moon_codec_encode_frame, @function
moon_codec_encode_frame:
    CODEC_ENCODE_FRAME_PROLOGUE ef_sse2

.Lef_sse2_copy:
.Lef_sse2_copy64:
    cmp rdx, 64
    jb .Lef_sse2_copy16
    movdqu xmm0, [rsi]
    movdqu xmm1, [rsi + 16]
    movdqu xmm2, [rsi + 32]
    movdqu xmm3, [rsi + 48]
    movdqu [rdi], xmm0
    movdqu [rdi + 16], xmm1
    movdqu [rdi + 32], xmm2
    movdqu [rdi + 48], xmm3
    add rsi, 64
    add rdi, 64
    sub rdx, 64
    jmp .Lef_sse2_copy64
.Lef_sse2_copy16:
    cmp rdx, 16
    jb .Lef_sse2_copy8
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    add rsi, 16
    add rdi, 16
    sub rdx, 16
    jmp .Lef_sse2_copy16
.Lef_sse2_copy8:
    cmp rdx, 8
    jb .Lef_sse2_copy1
    mov rax, [rsi]
    mov [rdi], rax
    add rsi, 8
    add rdi, 8
    sub rdx, 8
.Lef_sse2_copy1:
    test rdx, rdx
    jz .Lef_sse2_pad
.Lef_sse2_copy1_loop:
    mov al, [rsi]
    mov [rdi], al
    inc rsi
    inc rdi
    dec rdx
    jnz .Lef_sse2_copy1_loop

.Lef_sse2_pad:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    test rcx, rcx
    jz .Lef_sse2_done
.Lef_sse2_pad16:
    cmp rcx, 16
    jb .Lef_sse2_pad8
    movdqu [rdi], xmm0
    add rdi, 16
    sub rcx, 16
    jmp .Lef_sse2_pad16
.Lef_sse2_pad8:
    cmp rcx, 8
    jb .Lef_sse2_pad1
    mov qword ptr [rdi], 0
    add rdi, 8
    sub rcx, 8
.Lef_sse2_pad1:
    test rcx, rcx
    jz .Lef_sse2_done
.Lef_sse2_pad1_loop:
    mov byte ptr [rdi], 0
    inc rdi
    dec rcx
    jnz .Lef_sse2_pad1_loop

.Lef_sse2_done:
    mov rax, r12
    pop r13
    pop r12
    pop rbx
    ret

.Lef_sse2_err_raw_pad:
    mov rax, -1
    jmp .Lef_sse2_ret_err
.Lef_sse2_err_budget:
    mov rax, -2
    jmp .Lef_sse2_ret_err
.Lef_sse2_err_cap:
    mov rax, -3
.Lef_sse2_ret_err:
    pop r13
    pop r12
    pop rbx
    ret
.size moon_codec_encode_frame, .-moon_codec_encode_frame

// int64_t moon_codec_encode_frame_avx2(...)
// AVX2 128B/32B/16B/8B/1B single-pass frame encoder with YMM scrub + vzeroupper.
.p2align 4
.globl moon_codec_encode_frame_avx2
.type moon_codec_encode_frame_avx2, @function
moon_codec_encode_frame_avx2:
    CODEC_ENCODE_FRAME_PROLOGUE ef_avx2

.Lef_avx2_copy:
.Lef_avx2_copy128:
    cmp rdx, 128
    jb .Lef_avx2_copy32
    vmovdqu ymm0, [rsi]
    vmovdqu ymm1, [rsi + 32]
    vmovdqu ymm2, [rsi + 64]
    vmovdqu ymm3, [rsi + 96]
    vmovdqu [rdi], ymm0
    vmovdqu [rdi + 32], ymm1
    vmovdqu [rdi + 64], ymm2
    vmovdqu [rdi + 96], ymm3
    add rsi, 128
    add rdi, 128
    sub rdx, 128
    jmp .Lef_avx2_copy128
.Lef_avx2_copy32:
    cmp rdx, 32
    jb .Lef_avx2_copy16
    vmovdqu ymm0, [rsi]
    vmovdqu [rdi], ymm0
    add rsi, 32
    add rdi, 32
    sub rdx, 32
    jmp .Lef_avx2_copy32
.Lef_avx2_copy16:
    cmp rdx, 16
    jb .Lef_avx2_copy8
    vmovdqu xmm0, [rsi]
    vmovdqu [rdi], xmm0
    add rsi, 16
    add rdi, 16
    sub rdx, 16
.Lef_avx2_copy8:
    cmp rdx, 8
    jb .Lef_avx2_copy1
    mov rax, [rsi]
    mov [rdi], rax
    add rsi, 8
    add rdi, 8
    sub rdx, 8
.Lef_avx2_copy1:
    test rdx, rdx
    jz .Lef_avx2_pad
.Lef_avx2_copy1_loop:
    mov al, [rsi]
    mov [rdi], al
    inc rsi
    inc rdi
    dec rdx
    jnz .Lef_avx2_copy1_loop

.Lef_avx2_pad:
    vpxor ymm0, ymm0, ymm0
    vpxor ymm1, ymm1, ymm1
    vpxor ymm2, ymm2, ymm2
    vpxor ymm3, ymm3, ymm3
    test rcx, rcx
    jz .Lef_avx2_done
.Lef_avx2_pad32:
    cmp rcx, 32
    jb .Lef_avx2_pad16
    vmovdqu [rdi], ymm0
    add rdi, 32
    sub rcx, 32
    jmp .Lef_avx2_pad32
.Lef_avx2_pad16:
    cmp rcx, 16
    jb .Lef_avx2_pad8
    vmovdqu [rdi], xmm0
    add rdi, 16
    sub rcx, 16
.Lef_avx2_pad8:
    cmp rcx, 8
    jb .Lef_avx2_pad1
    mov qword ptr [rdi], 0
    add rdi, 8
    sub rcx, 8
.Lef_avx2_pad1:
    test rcx, rcx
    jz .Lef_avx2_done
.Lef_avx2_pad1_loop:
    mov byte ptr [rdi], 0
    inc rdi
    dec rcx
    jnz .Lef_avx2_pad1_loop

.Lef_avx2_done:
    vzeroupper
    mov rax, r12
    pop r13
    pop r12
    pop rbx
    ret

.Lef_avx2_err_raw_pad:
    mov rax, -1
    jmp .Lef_avx2_ret_err
.Lef_avx2_err_budget:
    mov rax, -2
    jmp .Lef_avx2_ret_err
.Lef_avx2_err_cap:
    mov rax, -3
.Lef_avx2_ret_err:
    pop r13
    pop r12
    pop rbx
    ret
.size moon_codec_encode_frame_avx2, .-moon_codec_encode_frame_avx2

// int32_t moon_codec_decode_slice(
//     DecoderState* dec     [rdi],
//     const uint8_t* input  [rsi],
//     uint64_t input_len    [rdx],
//     DecodeStep* out       [rcx]
// )
// Zero-copy streaming decoder step.
// Returns:
//    0 : OK; out->payload_off + out->payload_len <= out->consumed <= input_len
//   -1 : decoder already in failed state
//   -2 : invalid record length or padding budget (sets dec->failed = 1)
.p2align 4
.globl moon_codec_decode_slice
.type moon_codec_decode_slice, @function
moon_codec_decode_slice:
    cmp byte ptr [rdi + 43], 0
    jne .Lds_already_failed

    push rbx
    push r12
    push r13
    push r14
    push r15

    xor r8d, r8d                    // r8 = at = 0

.Lds_loop:
    cmp r8, rdx
    jae .Lds_exhausted

    // Check raw mode: records == initial && (mode_bits & 4) == 0
    movzx r9d, byte ptr [rdi + 8]   // mode_bits
    movzx r10d, byte ptr [rdi + 9]  // records
    mov r11d, 16
    mov eax, 8
    test r9d, 1
    cmovnz r11d, eax                // r11 = initial

    cmp r10d, r11d
    jne .Lds_not_raw
    test r9d, 4
    jnz .Lds_not_raw
    // Raw mode: borrow entire remainder input[at..input_len].
    mov [rcx + 0], rdx              // consumed = input_len
    mov [rcx + 8], r8               // payload_off = at
    mov rax, rdx
    sub rax, r8
    mov [rcx + 16], rax             // payload_len = input_len - at
    xor eax, eax
    jmp .Lds_epilogue

.Lds_not_raw:
    // Header accumulation phase: if used < 3
    mov r12, [rdi + 32]             // r12 = used
    cmp r12, 3
    jae .Lds_have_header

    mov rax, 3
    sub rax, r12                    // need = 3 - used
    mov r13, rdx
    sub r13, r8                     // avail = input_len - at
    cmp r13, rax
    cmovb rax, r13                  // n = min(need, avail) (1..=3)

    // Copy n bytes from input[at..at+n] -> dec->header[used..used+n]
    mov r13, rax
.Lds_copy_hdr:
    mov bl, byte ptr [rsi + r8]
    mov byte ptr [rdi + 40 + r12], bl
    inc r8
    inc r12
    dec r13
    jnz .Lds_copy_hdr

    mov [rdi + 32], r12             // store updated used
    cmp r12, 3
    jb .Lds_exhausted               // still need more header bytes

    // Complete 3-byte header parsed:
    //   length = (header[0] << 8) | header[1]
    //   pad    = header[2]
    movzx r14d, byte ptr [rdi + 40]
    shl r14d, 8
    movzx eax, byte ptr [rdi + 41]
    or r14d, eax                    // r14 = payload_left (length)
    movzx r15d, byte ptr [rdi + 42] // r15 = padding_left (pad)

    mov [rdi + 16], r14
    mov [rdi + 24], r15

    // Validate 1 <= length <= 16309
    test r14, r14
    jz .Lds_fail_budget
    cmp r14, 16309
    ja .Lds_fail_budget

    // Validate padding <= state.limit(length)
    mov rbx, [rdi + 0]              // credit
    // Preserve rcx (out) and rdx (input_len) — use r12, r13 as temps.
    CODEC_CALC_LIMIT r9, r10, rbx, r14, rax, r12, r13, .Lds_sparse, .Lds_zero, .Lds_limit_done

    cmp r15, rax
    ja .Lds_fail_budget

    // Update credit = min(credit + length, 16384)
    add rbx, r14
    mov eax, 16384
    cmp rbx, rax
    cmova rbx, rax

    // Recompute initial into r11d for credit spend check
    mov r11d, 16
    mov eax, 8
    test r9d, 1
    cmovnz r11d, eax
    cmp r10d, r11d
    jb .Lds_no_spend
    mov rax, r15
    shl rax, 7
    sub rbx, rax
.Lds_no_spend:
    mov [rdi + 0], rbx

.Lds_have_header:
    // Payload borrow phase: if payload_left != 0
    mov r14, [rdi + 16]             // payload_left
    test r14, r14
    jz .Lds_skip_padding

    mov rax, rdx
    sub rax, r8                     // avail = input_len - at
    cmp rax, r14
    cmova rax, r14                  // n = min(payload_left, avail)
    test rax, rax
    jz .Lds_exhausted

    sub r14, rax
    mov [rdi + 16], r14
    // If payload_left == 0 && padding_left == 0 -> complete record!
    test r14, r14
    jnz .Lds_return_payload
    cmp qword ptr [rdi + 24], 0
    jne .Lds_return_payload

    // Complete record: used = 0, records = min(records + 1, initial)
    mov qword ptr [rdi + 32], 0
    movzx r9d, byte ptr [rdi + 8]
    movzx r10d, byte ptr [rdi + 9]
    mov r11d, 16
    mov ebx, 8
    test r9d, 1
    cmovnz r11d, ebx
    lea ebx, [r10d + 1]
    cmp ebx, r11d
    cmova ebx, r11d
    mov byte ptr [rdi + 9], bl

.Lds_return_payload:
    lea r12, [r8 + rax]
    mov [rcx + 0], r12              // consumed = at + n
    mov [rcx + 8], r8               // payload_off = at
    mov [rcx + 16], rax             // payload_len = n
    xor eax, eax
    jmp .Lds_epilogue

.Lds_skip_padding:
    mov r15, [rdi + 24]             // padding_left
    mov rax, rdx
    sub rax, r8                     // avail = input_len - at
    cmp rax, r15
    cmova rax, r15                  // n = min(padding_left, avail)
    sub r15, rax
    mov [rdi + 24], r15
    add r8, rax
    test r15, r15
    jnz .Lds_exhausted

    // Padding finished -> complete record and continue loop!
    mov qword ptr [rdi + 32], 0
    movzx r9d, byte ptr [rdi + 8]
    movzx r10d, byte ptr [rdi + 9]
    mov r11d, 16
    mov ebx, 8
    test r9d, 1
    cmovnz r11d, ebx
    lea ebx, [r10d + 1]
    cmp ebx, r11d
    cmova ebx, r11d
    mov byte ptr [rdi + 9], bl
    jmp .Lds_loop

.Lds_exhausted:
    mov [rcx + 0], r8               // consumed = at
    mov [rcx + 8], r8               // payload_off = at
    mov qword ptr [rcx + 16], 0     // payload_len = 0
    xor eax, eax
    jmp .Lds_epilogue

.Lds_fail_budget:
    mov byte ptr [rdi + 43], 1
    mov eax, -2

.Lds_epilogue:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Lds_already_failed:
    mov eax, -1
    ret
.size moon_codec_decode_slice, .-moon_codec_decode_slice
