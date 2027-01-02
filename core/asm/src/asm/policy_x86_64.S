// x86_64 assembly implementation of pure-memory policy primitives:
//   - moon_policy_valid_dns_name
//   - moon_policy_ipv4_is_public_avx2 (14 CIDR ranges in parallel, branchless)
//   - moon_policy_ipv4_is_public_scalar
//   - moon_policy_ipv6_is_public
//   - moon_policy_budget_try_acquire / moon_policy_budget_release

.section .rodata
// 14 blocked IPv4 CIDR ranges (lanes 14..15 duplicate 224.0.0.0/3).
.balign 32
moon_v4_masks_0:
    .long 0xff000000, 0xff000000, 0xffc00000, 0xff000000
    .long 0xffff0000, 0xfff00000, 0xffffff00, 0xffffff00
moon_v4_nets_0:
    .long 0x00000000, 0x0a000000, 0x64400000, 0x7f000000
    .long 0xa9fe0000, 0xac100000, 0xc0000000, 0xc0000200
moon_v4_masks_1:
    .long 0xffffff00, 0xffff0000, 0xfffe0000, 0xffffff00
    .long 0xffffff00, 0xe0000000, 0xe0000000, 0xe0000000
moon_v4_nets_1:
    .long 0xc0586300, 0xc0a80000, 0xc6120000, 0xc6336400
    .long 0xcb007100, 0xe0000000, 0xe0000000, 0xe0000000

.text

// uint8_t moon_policy_valid_dns_name(const uint8_t* ptr [rdi], size_t len [rsi])
// Exact match for core/src/policy.rs::valid_dns_name:
//   - 1 <= len <= 253
//   - split on '.': each label 1..=63 bytes, neither starts nor ends with '-',
//     all bytes ASCII alphanumeric or '-'.
.p2align 4
.globl moon_policy_valid_dns_name
.type moon_policy_valid_dns_name, @function
moon_policy_valid_dns_name:
    test rsi, rsi
    jz .Ldns_invalid
    cmp rsi, 253
    ja .Ldns_invalid

    xor ecx, ecx                    // index = 0
    xor edx, edx                    // label_len = 0
    xor r8d, r8d                    // prev_byte = 0

.Ldns_loop:
    movzx eax, byte ptr [rdi + rcx]
    cmp al, '.'
    je .Ldns_dot

    // Check ASCII alphanumeric or '-':
    // '0'..'9' (0x30..0x39), 'A'..'Z' (0x41..0x5a), 'a'..'z' (0x61..0x7a), '-' (0x2d)
    cmp al, '-'
    je .Ldns_hyphen

    lea r9d, [rax - '0']
    cmp r9d, 9
    jbe .Ldns_char_ok

    mov r9d, eax
    or r9d, 0x20
    sub r9d, 'a'
    cmp r9d, 25
    ja .Ldns_invalid
    jmp .Ldns_char_ok

.Ldns_hyphen:
    // Label must not start with '-'.
    test edx, edx
    jz .Ldns_invalid

.Ldns_char_ok:
    inc edx
    cmp edx, 63
    ja .Ldns_invalid
    mov r8d, eax
    inc rcx
    cmp rcx, rsi
    jne .Ldns_loop

    // End of input: final label must be non-empty and not end with '-'.
    test edx, edx
    jz .Ldns_invalid
    cmp r8b, '-'
    je .Ldns_invalid
    mov eax, 1
    ret

.Ldns_dot:
    // Dot terminates current label: must be non-empty and not end with '-'.
    test edx, edx
    jz .Ldns_invalid
    cmp r8b, '-'
    je .Ldns_invalid
    xor edx, edx
    xor r8d, r8d
    inc rcx
    cmp rcx, rsi
    jne .Ldns_loop
    // Trailing dot leaves an empty final label -> invalid.

.Ldns_invalid:
    xor eax, eax
    ret
.size moon_policy_valid_dns_name, .-moon_policy_valid_dns_name

// uint8_t moon_policy_ipv4_is_public_avx2(uint32_t ip_be_as_host_u32 [edi])
// Checks all 14 blocked IPv4 CIDR ranges in parallel (zero branches).
.p2align 4
.globl moon_policy_ipv4_is_public_avx2
.type moon_policy_ipv4_is_public_avx2, @function
moon_policy_ipv4_is_public_avx2:
    vmovd xmm0, edi
    vpbroadcastd ymm0, xmm0
    vpand ymm1, ymm0, [rip + moon_v4_masks_0]
    vpcmpeqd ymm1, ymm1, [rip + moon_v4_nets_0]
    vpand ymm2, ymm0, [rip + moon_v4_masks_1]
    vpcmpeqd ymm2, ymm2, [rip + moon_v4_nets_1]
    vpor ymm1, ymm1, ymm2
    vptest ymm1, ymm1
    setz al
    movzx eax, al
    vzeroupper
    ret
.size moon_policy_ipv4_is_public_avx2, .-moon_policy_ipv4_is_public_avx2

// uint8_t moon_policy_ipv4_is_public_scalar(uint32_t ip_be_as_host_u32 [edi])
.p2align 4
.globl moon_policy_ipv4_is_public_scalar
.type moon_policy_ipv4_is_public_scalar, @function
moon_policy_ipv4_is_public_scalar:
    lea rsi, [rip + moon_v4_masks_0]
    lea rdx, [rip + moon_v4_nets_0]
    xor ecx, ecx
.Lv4_loop0:
    mov eax, edi
    and eax, dword ptr [rsi + rcx * 4]
    cmp eax, dword ptr [rdx + rcx * 4]
    je .Lv4_blocked
    inc rcx
    cmp rcx, 8
    jne .Lv4_loop0

    lea rsi, [rip + moon_v4_masks_1]
    lea rdx, [rip + moon_v4_nets_1]
    xor ecx, ecx
.Lv4_loop1:
    mov eax, edi
    and eax, dword ptr [rsi + rcx * 4]
    cmp eax, dword ptr [rdx + rcx * 4]
    je .Lv4_blocked
    inc rcx
    cmp rcx, 6
    jne .Lv4_loop1

    mov eax, 1
    ret
.Lv4_blocked:
    xor eax, eax
    ret
.size moon_policy_ipv4_is_public_scalar, .-moon_policy_ipv4_is_public_scalar

// uint8_t moon_policy_ipv6_is_public(uint16_t seg0 [edi], uint16_t seg1 [esi])
// Accepts global unicast 2000::/3 excluding 2001:0000..01ff, 2001:0db8, 2002::/16, 3fff:0000..0fff.
.p2align 4
.globl moon_policy_ipv6_is_public
.type moon_policy_ipv6_is_public, @function
moon_policy_ipv6_is_public:
    movzx edi, di
    movzx esi, si
    // Require (seg0 & 0xe000) == 0x2000
    mov eax, edi
    and eax, 0xe000
    cmp eax, 0x2000
    jne .Lv6_blocked
    // Reject 2002::/16
    cmp edi, 0x2002
    je .Lv6_blocked
    // Check 2001::/16 exclusions
    cmp edi, 0x2001
    jne .Lv6_check_3fff
    cmp esi, 0x0200
    jb .Lv6_blocked
    cmp esi, 0x0db8
    je .Lv6_blocked
    mov eax, 1
    ret
.Lv6_check_3fff:
    cmp edi, 0x3fff
    jne .Lv6_ok
    cmp esi, 0x1000
    jb .Lv6_blocked
.Lv6_ok:
    mov eax, 1
    ret
.Lv6_blocked:
    xor eax, eax
    ret
.size moon_policy_ipv6_is_public, .-moon_policy_ipv6_is_public

// uint8_t moon_policy_budget_try_acquire(uint64_t* active [rdi], uint64_t maximum [rsi])
// Lock-free atomic increment bounded by maximum using lock cmpxchg.
// Returns 1 on acquisition, 0 when saturated.
.p2align 4
.globl moon_policy_budget_try_acquire
.type moon_policy_budget_try_acquire, @function
moon_policy_budget_try_acquire:
    mov rax, [rdi]
.Lbudget_cas:
    cmp rax, rsi
    jae .Lbudget_full
    lea rcx, [rax + 1]
    lock cmpxchg [rdi], rcx
    je .Lbudget_ok
    pause
    jmp .Lbudget_cas
.Lbudget_ok:
    mov eax, 1
    ret
.Lbudget_full:
    xor eax, eax
    ret
.size moon_policy_budget_try_acquire, .-moon_policy_budget_try_acquire

// void moon_policy_budget_release(uint64_t* active [rdi])
.p2align 4
.globl moon_policy_budget_release
.type moon_policy_budget_release, @function
moon_policy_budget_release:
    lock dec qword ptr [rdi]
    ret
.size moon_policy_budget_release, .-moon_policy_budget_release
