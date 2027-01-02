// x86_64 assembly kernels for server-side hot-path security & pacing:
//   - moon_server_normalized_header_eq : SSE2 16B/iter CGI-normalized header compare
//   - moon_server_is_proxy_header      : O(1) length-dispatched proxy metadata filter
//   - moon_server_has_ascii_upper      : SSE2 16B/iter HTTP/3 uppercase header detector
//   - moon_server_valid_http_token     : RFC 9110 tchar 256B lookup validator
//   - moon_server_rate_try_reserve     : hardware 128-bit mul/div token-bucket pacing
//   - moon_server_rate_refund          : overflow-safe token-bucket refund
//
// Struct layouts (must match #[repr(C)] definitions in core/asm/src/server.rs):
//   RateBucketState (16 bytes, align 8):
//     +0  : u64 credit       (0..=16_384_000_000_000)
//     +8  : u64 updated_ns
//
//   RateReserveOut (16 bytes, align 8):
//     +0  : u64 granted      (bytes reserved when rc == 1)
//     +8  : u64 wait_ns      (delay in ns when rc == 0)

.section .rodata
.p2align 4
.Lvec_bias_upper:
    // Adding 0x3F (63) maps 'A'..'Z' (0x41..0x5A) -> 0x80..0x99 (-128..-103 signed).
    .byte 0x3f,0x3f,0x3f,0x3f,0x3f,0x3f,0x3f,0x3f
    .byte 0x3f,0x3f,0x3f,0x3f,0x3f,0x3f,0x3f,0x3f
.Lvec_bound_upper:
    // Signed -102 (0x9A): pcmpgtb(0x9A, x + 0x3F) is 0xFF iff x in 'A'..'Z'.
    .byte 0x9a,0x9a,0x9a,0x9a,0x9a,0x9a,0x9a,0x9a
    .byte 0x9a,0x9a,0x9a,0x9a,0x9a,0x9a,0x9a,0x9a
.Lvec_mask_0x20:
    .byte 0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20
    .byte 0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20
.Lvec_underscore:
    .byte 0x5f,0x5f,0x5f,0x5f,0x5f,0x5f,0x5f,0x5f
    .byte 0x5f,0x5f,0x5f,0x5f,0x5f,0x5f,0x5f,0x5f
.Lvec_hyphen:
    .byte 0x2d,0x2d,0x2d,0x2d,0x2d,0x2d,0x2d,0x2d
    .byte 0x2d,0x2d,0x2d,0x2d,0x2d,0x2d,0x2d,0x2d

// Canonical lowercase proxy headers (matches core/src/ingress.rs::PROXY_HEADERS).
.Lhdr_proxy:
    .ascii "proxy"
.Lhdr_padding:
    .ascii "padding"
.Lhdr_fastopen:
    .ascii "fastopen"
.Lhdr_proxy_connection:
    .ascii "proxy-connection"
.Lhdr_proxy_authenticate:
    .ascii "proxy-authenticate"
.Lhdr_padding_type_reply:
    .ascii "padding-type-reply"
.Lhdr_proxy_authorization:
    .ascii "proxy-authorization"
.Lhdr_padding_type_request:
    .ascii "padding-type-request"
.Lhdr_proxy_auth_info:
    .ascii "proxy-authentication-info"

// RFC 9110 tchar lookup table (256 bytes): 1 if valid token char, else 0.
// Allowed: 0-9, A-Z, a-z, and ! # $ % & ' * + - . ^ _ ` | ~
.p2align 6
.Ltchar_table:
    // 0x00..0x1F (control)
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    // 0x20..0x2F: SP ! " # $ % & ' ( ) * + , - . /
    .byte 0,1,0,1,1,1,1,1,0,0,1,1,0,1,1,0
    // 0x30..0x3F: 0-9 : ; < = > ?
    .byte 1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0
    // 0x40..0x4F: @ A-O
    .byte 0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
    // 0x50..0x5F: P-Z [ \ ] ^ _
    .byte 1,1,1,1,1,1,1,1,1,1,1,0,0,0,1,1
    // 0x60..0x6F: ` a-o
    .byte 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
    // 0x70..0x7F: p-z lbrace bar rbrace tilde DEL
    .byte 1,1,1,1,1,1,1,1,1,1,1,0,1,0,1,0
    // 0x80..0xFF (non-ASCII)
    .zero 128

.text

// uint8_t moon_server_normalized_header_eq(
//     const uint8_t* name      [rdi],
//     const uint8_t* canonical [rsi],
//     uint64_t len             [rdx]
// )
// Matches core/src/ingress.rs::normalized_header_eq for equal-length slices:
//   all (a.to_ascii_lowercase() == b || (a == '_' && b == '-'))
// Strictly bounded by `len`; never dereferences when len == 0.
// Scrubs xmm0..xmm3 before returning.
.p2align 4
.globl moon_server_normalized_header_eq
.type moon_server_normalized_header_eq, @function
moon_server_normalized_header_eq:
    cmp rdx, 16
    jb .Lnhe_scalar_entry

    movdqa xmm4, [rip + .Lvec_bias_upper]
    movdqa xmm5, [rip + .Lvec_bound_upper]
    movdqa xmm6, [rip + .Lvec_mask_0x20]
    movdqa xmm7, [rip + .Lvec_underscore]
    movdqa xmm8, [rip + .Lvec_hyphen]

.Lnhe_vec16:
    movdqu xmm0, [rdi]              // a_orig
    movdqu xmm1, [rsi]              // b

    // Lowercase ASCII 'A'..'Z' in xmm0 -> xmm2
    movdqa xmm2, xmm0
    paddb xmm2, xmm4
    movdqa xmm3, xmm5
    pcmpgtb xmm3, xmm2              // 0xFF where a in 'A'..'Z'
    pand xmm3, xmm6                 // 0x20 where a in 'A'..'Z'
    movdqa xmm2, xmm0
    por xmm2, xmm3                  // a_lower
    pcmpeqb xmm2, xmm1              // a_lower == b

    // Check (a_orig == '_' && b == '-')
    pcmpeqb xmm0, xmm7
    movdqa xmm3, xmm1
    pcmpeqb xmm3, xmm8
    pand xmm0, xmm3
    por xmm2, xmm0                  // (a_lower == b) || (a == '_' && b == '-')

    pmovmskb eax, xmm2
    cmp eax, 0xffff
    jne .Lnhe_false_scrub

    add rdi, 16
    add rsi, 16
    sub rdx, 16
    cmp rdx, 16
    jae .Lnhe_vec16

    // Scrub XMM scratch before falling into scalar tail (so all paths end clean).
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8

.Lnhe_scalar_entry:
    test rdx, rdx
    jz .Lnhe_true
.Lnhe_scalar_loop:
    movzx eax, byte ptr [rdi]
    movzx ecx, byte ptr [rsi]
    // a_lower = (a in 'A'..'Z') ? (a | 0x20) : a
    lea r8d, [eax - 0x41]
    mov r9d, eax
    or r9d, 0x20
    cmp r8b, 26
    cmovb eax, r9d
    cmp eax, ecx
    je .Lnhe_scalar_next
    // Check (a_orig == '_' && b == '-'): note '_' (0x5f) is unchanged by lowercasing.
    cmp eax, 0x5f
    jne .Lnhe_false_clean
    cmp ecx, 0x2d
    jne .Lnhe_false_clean
.Lnhe_scalar_next:
    inc rdi
    inc rsi
    dec rdx
    jnz .Lnhe_scalar_loop

.Lnhe_true:
    mov eax, 1
    ret

.Lnhe_false_scrub:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8
.Lnhe_false_clean:
    xor eax, eax
    ret
.size moon_server_normalized_header_eq, .-moon_server_normalized_header_eq

// uint8_t moon_server_is_proxy_header(
//     const uint8_t* name [rdi],
//     uint64_t len        [rsi]
// )
// O(1) length-dispatched CGI-normalized proxy header detector.
// Rejects non-matching lengths (90%+ of real HTTP headers) without reading memory.
.p2align 4
.globl moon_server_is_proxy_header
.type moon_server_is_proxy_header, @function
moon_server_is_proxy_header:
    mov rdx, rsi
    cmp rsi, 16
    je .Liph_16
    jb .Liph_lt16
    cmp rsi, 19
    je .Liph_19
    cmp rsi, 18
    je .Liph_18
    cmp rsi, 20
    je .Liph_20
    cmp rsi, 25
    je .Liph_25
    xor eax, eax
    ret

.Liph_lt16:
    cmp rsi, 5
    je .Liph_5
    cmp rsi, 7
    je .Liph_7
    cmp rsi, 8
    je .Liph_8
    xor eax, eax
    ret

.Liph_5:
    lea rsi, [rip + .Lhdr_proxy]
    jmp moon_server_normalized_header_eq
.Liph_7:
    lea rsi, [rip + .Lhdr_padding]
    jmp moon_server_normalized_header_eq
.Liph_8:
    lea rsi, [rip + .Lhdr_fastopen]
    jmp moon_server_normalized_header_eq
.Liph_16:
    lea rsi, [rip + .Lhdr_proxy_connection]
    jmp moon_server_normalized_header_eq
.Liph_19:
    lea rsi, [rip + .Lhdr_proxy_authorization]
    jmp moon_server_normalized_header_eq
.Liph_20:
    lea rsi, [rip + .Lhdr_padding_type_request]
    jmp moon_server_normalized_header_eq
.Liph_25:
    lea rsi, [rip + .Lhdr_proxy_auth_info]
    jmp moon_server_normalized_header_eq

.Liph_18:
    // Two 18-byte headers: "proxy-authenticate" and "padding-type-reply".
    push rbx
    mov rbx, rdi
    lea rsi, [rip + .Lhdr_proxy_authenticate]
    mov edx, 18
    call moon_server_normalized_header_eq
    test eax, eax
    jnz .Liph_18_done
    mov rdi, rbx
    lea rsi, [rip + .Lhdr_padding_type_reply]
    mov edx, 18
    call moon_server_normalized_header_eq
.Liph_18_done:
    pop rbx
    ret
.size moon_server_is_proxy_header, .-moon_server_is_proxy_header

// uint8_t moon_server_has_ascii_upper(
//     const uint8_t* ptr [rdi],
//     uint64_t len       [rsi]
// )
// Returns 1 if any byte in ptr[0..len] is ASCII 'A'..'Z', else 0.
// Uses SSE2 16B/iter parallel range check; strictly bounded by len; scrubs XMM.
.p2align 4
.globl moon_server_has_ascii_upper
.type moon_server_has_ascii_upper, @function
moon_server_has_ascii_upper:
    cmp rsi, 16
    jb .Lhau_scalar_entry

    movdqa xmm2, [rip + .Lvec_bias_upper]
    movdqa xmm3, [rip + .Lvec_bound_upper]

.Lhau_vec16:
    movdqu xmm0, [rdi]
    paddb xmm0, xmm2
    movdqa xmm1, xmm3
    pcmpgtb xmm1, xmm0              // 0xFF iff byte in 'A'..'Z'
    pmovmskb eax, xmm1
    test eax, eax
    jnz .Lhau_found_scrub

    add rdi, 16
    sub rsi, 16
    cmp rsi, 16
    jae .Lhau_vec16

    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3

.Lhau_scalar_entry:
    test rsi, rsi
    jz .Lhau_not_found
.Lhau_scalar_loop:
    movzx eax, byte ptr [rdi]
    sub eax, 0x41
    cmp al, 26
    jb .Lhau_found_clean
    inc rdi
    dec rsi
    jnz .Lhau_scalar_loop

.Lhau_not_found:
    xor eax, eax
    ret

.Lhau_found_scrub:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
.Lhau_found_clean:
    mov eax, 1
    ret
.size moon_server_has_ascii_upper, .-moon_server_has_ascii_upper

// uint8_t moon_server_valid_http_token(
//     const uint8_t* ptr [rdi],
//     uint64_t len       [rsi]
// )
// Returns 1 iff len > 0 and every byte is an RFC 9110 tchar.
// Strictly bounded by len; never dereferences when len == 0.
.p2align 4
.globl moon_server_valid_http_token
.type moon_server_valid_http_token, @function
moon_server_valid_http_token:
    test rsi, rsi
    jz .Lvht_false
    lea rcx, [rip + .Ltchar_table]
.Lvht_loop:
    movzx eax, byte ptr [rdi]
    cmp byte ptr [rcx + rax], 0
    je .Lvht_false
    inc rdi
    dec rsi
    jnz .Lvht_loop
    mov eax, 1
    ret
.Lvht_false:
    xor eax, eax
    ret
.size moon_server_valid_http_token, .-moon_server_valid_http_token

// =============================================================================
// Token-bucket wire-byte pacing (hardware 128-bit mul/div, overflow-safe)
//   BURST      = 16384
//   UNIT       = 1_000_000_000
//   MAX_CREDIT = 16_384_000_000_000 (0x0000_0EE6_B280_0000)
// =============================================================================

// int32_t moon_server_rate_try_reserve(
//     RateBucketState* bucket [rdi],
//     uint64_t rate_bps       [rsi],
//     uint64_t now_ns         [rdx],
//     uint64_t wanted         [rcx],
//     uint8_t exact           [r8d],
//     RateReserveOut* out     [r9]
// )
// Returns:
//    1 : granted (out->granted = reserved bytes, out->wait_ns = 0)
//    0 : delayed (out->granted = 0, out->wait_ns = nanoseconds to wait)
//   -1 : invalid request (wanted > BURST or rate_bps == 0; out->wait_ns = UNIT)
.p2align 4
.globl moon_server_rate_try_reserve
.type moon_server_rate_try_reserve, @function
moon_server_rate_try_reserve:
    mov r10, 1000000000             // UNIT = 1e9
    test rsi, rsi
    jz .Lrr_invalid
    cmp rcx, 16384                  // wanted > BURST?
    ja .Lrr_invalid

    push rbx
    push r12

    mov r11, 16384000000000         // MAX_CREDIT = BURST * UNIT
    mov rbx, [rdi + 0]              // credit
    mov rax, [rdi + 8]              // updated_ns

    // elapsed = now_ns.saturating_sub(updated_ns); updated_ns = max(updated_ns, now_ns)
    cmp rdx, rax
    jbe .Lrr_no_refill
    mov [rdi + 8], rdx
    sub rdx, rax                    // rdx = elapsed_ns
    mov rax, rdx
    mul rsi                         // rdx:rax = elapsed_ns * rate_bps (128-bit)
    test rdx, rdx
    jnz .Lrr_cap_credit
    add rbx, rax
    jc .Lrr_cap_credit
    cmp rbx, r11
    jbe .Lrr_credit_ready
.Lrr_cap_credit:
    mov rbx, r11
    jmp .Lrr_credit_ready

.Lrr_no_refill:
    cmp rbx, r11
    cmova rbx, r11

.Lrr_credit_ready:
    mov [rdi + 0], rbx              // store refilled credit

    // Compute `needed_bytes`:
    //   if exact != 0: wanted
    //   else: min(wanted, clamp(ceil(rate_bps / 100), 1, 16384))
    mov r12, rcx                    // needed_bytes = wanted
    test r8b, r8b
    jnz .Lrr_have_needed_bytes

    // ceil(rate_bps / 100) clamped to [1, 16384] without slow `div`:
    // If rate_bps >= 1_638_400, clamped result is immediately 16384.
    mov r11d, 16384
    cmp rsi, 1638400
    jae .Lrr_have_quantum
    lea rax, [rsi + 99]
    mov edx, 0x51eb851f             // ceil(2^37 / 100)
    imul rax, rdx
    shr rax, 37                     // exact floor((rate_bps + 99) / 100)
    mov r11d, 1
    cmp rax, r11
    cmovb rax, r11
    mov r11, rax
.Lrr_have_quantum:
    // min(wanted, quantum)
    cmp r11, r12
    cmovb r12, r11

.Lrr_have_needed_bytes:
    // needed_credit = needed_bytes * UNIT (fits in u64 since needed_bytes <= 16384)
    mov rax, r12
    imul rax, r10                   // rax = needed_credit

    cmp rbx, rax
    jb .Lrr_need_wait

    // Sufficient credit!
    // reserved = exact ? wanted : min(wanted, credit / UNIT)
    mov r12, rcx                    // reserved = wanted
    test r8b, r8b
    jnz .Lrr_charge
    // Exact credit / 1_000_000_000 via 128-bit reciprocal (exact for all credit <= 16384*1e9):
    mov rax, 0x89705f4136b4a598     // ceil(2^(64+29) / 1_000_000_000)
    mul rbx                         // rdx = high 64 bits
    shr rdx, 29                     // rdx = floor(credit / 1e9)
    cmp rdx, r12
    cmovb r12, rdx

.Lrr_charge:
    mov rax, r12
    imul rax, r10                   // charge = reserved * UNIT
    sub rbx, rax
    mov [rdi + 0], rbx
    mov [r9 + 0], r12               // out->granted = reserved
    mov qword ptr [r9 + 8], 0       // out->wait_ns = 0
    pop r12
    pop rbx
    mov eax, 1
    ret

.Lrr_need_wait:
    // deficit = needed_credit - credit (1..=MAX_CREDIT, fits in u64).
    // wait_ns = ceil(deficit / rate_bps) = (deficit + rate_bps - 1) / rate_bps.
    // Use 128-bit add (rax + rsi - 1 -> rdx:rax) before div rsi; guard against
    // quotient overflow (rdx >= rsi -> wait_ns = u64::MAX).
    sub rax, rbx                    // rax = deficit
    xor edx, edx
    lea r11, [rsi - 1]
    add rax, r11
    adc rdx, 0
    cmp rdx, rsi
    jae .Lrr_wait_sat
    div rsi                         // rax = ceil(deficit / rate_bps)
    jmp .Lrr_wait_store
.Lrr_wait_sat:
    mov rax, -1                     // u64::MAX
.Lrr_wait_store:
    mov qword ptr [r9 + 0], 0       // out->granted = 0
    mov [r9 + 8], rax               // out->wait_ns = wait_ns
    pop r12
    pop rbx
    xor eax, eax
    ret

.Lrr_invalid:
    mov qword ptr [r9 + 0], 0
    mov [r9 + 8], r10               // 1 second penalty matching rate.rs
    mov eax, -1
    ret
.size moon_server_rate_try_reserve, .-moon_server_rate_try_reserve

// void moon_server_rate_refund(
//     RateBucketState* bucket [rdi],
//     uint64_t bytes          [rsi]
// )
// Overflow-safe saturating refund capped at MAX_CREDIT (16_384_000_000_000).
.p2align 4
.globl moon_server_rate_refund
.type moon_server_rate_refund, @function
moon_server_rate_refund:
    test rsi, rsi
    jz .Lrf_done
    mov r8, 16384000000000          // MAX_CREDIT
    cmp rsi, 16384
    jae .Lrf_cap
    mov rax, 1000000000             // UNIT
    imul rax, rsi                   // bytes * UNIT (fits in u64 since bytes < 16384)
    add rax, [rdi + 0]
    jc .Lrf_cap
    cmp rax, r8
    cmova rax, r8
    mov [rdi + 0], rax
    ret
.Lrf_cap:
    mov [rdi + 0], r8
.Lrf_done:
    ret
.size moon_server_rate_refund, .-moon_server_rate_refund
