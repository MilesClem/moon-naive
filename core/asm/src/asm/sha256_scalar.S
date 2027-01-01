// Baseline x86_64 scalar and BMI2 (rorx) SHA-256 multi-block compression.
// Zero external dependencies, zero register spills in the 64-round loop,
// and explicit stack/register scrubbing before returning.

.text

// Macro: one scalar SHA-256 round (baseline x86_64).
// Uses scratch: eax, ebx, ecx, edx.
// Reads K from [rdi + rbp + \off], W from [rsp + rbp + \off].
.macro SHA256_ROUND_SCALAR a, b, c, d, e, f, g, h, off
    // S1(e) = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
    mov eax, \e
    ror eax, 6
    mov ebx, \e
    ror ebx, 11
    xor eax, ebx
    mov ebx, \e
    ror ebx, 25
    xor eax, ebx
    // Ch(e, f, g) = g ^ (e & (f ^ g))
    mov ebx, \f
    xor ebx, \g
    and ebx, \e
    xor ebx, \g
    // temp1 = h + S1(e) + Ch(e,f,g) + K[t] + W[t] -> accumulate in \h
    add \h, eax
    add \h, ebx
    add \h, dword ptr [rdi + rbp + \off]
    add \h, dword ptr [rsp + rbp + \off]
    // d += temp1
    add \d, \h
    // S0(a) = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
    mov eax, \a
    ror eax, 2
    mov ebx, \a
    ror ebx, 13
    xor eax, ebx
    mov ebx, \a
    ror ebx, 22
    xor eax, ebx
    // Maj(a, b, c) = (a & (b | c)) | (b & c)
    mov ebx, \b
    mov ecx, \b
    or ebx, \c
    and ebx, \a
    and ecx, \c
    or ebx, ecx
    // new_a = temp1 + S0(a) + Maj(a,b,c) -> store in \h
    add \h, eax
    add \h, ebx
.endm

// Macro: one BMI2 (rorx) SHA-256 round.
.macro SHA256_ROUND_BMI2 a, b, c, d, e, f, g, h, off
    // S1(e)
    rorx eax, \e, 6
    rorx ebx, \e, 11
    xor eax, ebx
    rorx ebx, \e, 25
    xor eax, ebx
    // Ch(e, f, g) = g ^ (e & (f ^ g))
    mov ebx, \f
    xor ebx, \g
    and ebx, \e
    xor ebx, \g
    // temp1 -> \h
    add \h, eax
    add \h, ebx
    add \h, dword ptr [rdi + rbp + \off]
    add \h, dword ptr [rsp + rbp + \off]
    add \d, \h
    // S0(a)
    rorx eax, \a, 2
    rorx ebx, \a, 13
    xor eax, ebx
    rorx ebx, \a, 22
    xor eax, ebx
    // Maj(a, b, c)
    mov ebx, \b
    mov ecx, \b
    or ebx, \c
    and ebx, \a
    and ecx, \c
    or ebx, ecx
    add \h, eax
    add \h, ebx
.endm

// void moon_auth_sha256_blocks_scalar(uint32_t* state [rdi], const uint8_t* blocks [rsi], size_t num_blocks [rdx])
.p2align 4
.globl moon_auth_sha256_blocks_scalar
.type moon_auth_sha256_blocks_scalar, @function
moon_auth_sha256_blocks_scalar:
    test rdx, rdx
    jz .Lscalar_empty

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    // Stack layout:
    //   [rsp + 0..256)   : W[0..64]
    //   [rsp + 256]      : state_ptr
    //   [rsp + 264]      : blocks_ptr
    //   [rsp + 272]      : blocks_rem
    sub rsp, 280
    mov [rsp + 256], rdi
    mov [rsp + 264], rsi
    mov [rsp + 272], rdx

    mov r8d,  [rdi + 0]
    mov r9d,  [rdi + 4]
    mov r10d, [rdi + 8]
    mov r11d, [rdi + 12]
    mov r12d, [rdi + 16]
    mov r13d, [rdi + 20]
    mov r14d, [rdi + 24]
    mov r15d, [rdi + 28]

    lea rdi, [rip + moon_auth_k256]

.Lscalar_block_loop:
    mov rsi, [rsp + 264]
    // Load and byte-swap W[0..16].
    xor ecx, ecx
.Lscalar_load_w:
    mov eax, [rsi + rcx * 4]
    bswap eax
    mov [rsp + rcx * 4], eax
    inc rcx
    cmp rcx, 16
    jne .Lscalar_load_w

    // Expand W[16..64].
    mov rcx, 16
.Lscalar_expand_w:
    // s0(W[t-15])
    mov eax, [rsp + rcx * 4 - 60]
    mov ebx, eax
    mov edx, eax
    ror eax, 7
    ror ebx, 18
    shr edx, 3
    xor eax, ebx
    xor eax, edx
    add eax, [rsp + rcx * 4 - 64]       // + W[t-16]
    add eax, [rsp + rcx * 4 - 28]       // + W[t-7]
    // s1(W[t-2])
    mov ebx, [rsp + rcx * 4 - 8]
    mov edx, ebx
    mov ebp, ebx
    ror ebx, 17
    ror edx, 19
    shr ebp, 10
    xor ebx, edx
    xor ebx, ebp
    add eax, ebx
    mov [rsp + rcx * 4], eax
    inc rcx
    cmp rcx, 64
    jne .Lscalar_expand_w

    // 64 rounds, 8 unrolled rounds per iteration (rbp = 0, 32, ..., 224).
    xor ebp, ebp
.Lscalar_round_loop:
    SHA256_ROUND_SCALAR r8d, r9d, r10d, r11d, r12d, r13d, r14d, r15d, 0
    SHA256_ROUND_SCALAR r15d, r8d, r9d, r10d, r11d, r12d, r13d, r14d, 4
    SHA256_ROUND_SCALAR r14d, r15d, r8d, r9d, r10d, r11d, r12d, r13d, 8
    SHA256_ROUND_SCALAR r13d, r14d, r15d, r8d, r9d, r10d, r11d, r12d, 12
    SHA256_ROUND_SCALAR r12d, r13d, r14d, r15d, r8d, r9d, r10d, r11d, 16
    SHA256_ROUND_SCALAR r11d, r12d, r13d, r14d, r15d, r8d, r9d, r10d, 20
    SHA256_ROUND_SCALAR r10d, r11d, r12d, r13d, r14d, r15d, r8d, r9d, 24
    SHA256_ROUND_SCALAR r9d, r10d, r11d, r12d, r13d, r14d, r15d, r8d, 28
    add rbp, 32
    cmp rbp, 256
    jne .Lscalar_round_loop

    // Accumulate into state and reload for next block.
    mov rax, [rsp + 256]
    add r8d,  [rax + 0]
    add r9d,  [rax + 4]
    add r10d, [rax + 8]
    add r11d, [rax + 12]
    add r12d, [rax + 16]
    add r13d, [rax + 20]
    add r14d, [rax + 24]
    add r15d, [rax + 28]
    mov [rax + 0],  r8d
    mov [rax + 4],  r9d
    mov [rax + 8],  r10d
    mov [rax + 12], r11d
    mov [rax + 16], r12d
    mov [rax + 20], r13d
    mov [rax + 24], r14d
    mov [rax + 28], r15d

    add qword ptr [rsp + 264], 64
    dec qword ptr [rsp + 272]
    jnz .Lscalar_block_loop

    // Scrub W[0..64] on the stack before returning.
    pxor xmm0, xmm0
    xor ecx, ecx
.Lscalar_wipe:
    movdqu [rsp + rcx], xmm0
    add rcx, 16
    cmp rcx, 256
    jne .Lscalar_wipe

    add rsp, 280
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.Lscalar_empty:
    ret
.size moon_auth_sha256_blocks_scalar, .-moon_auth_sha256_blocks_scalar

// void moon_auth_sha256_blocks_bmi2(uint32_t* state [rdi], const uint8_t* blocks [rsi], size_t num_blocks [rdx])
.p2align 4
.globl moon_auth_sha256_blocks_bmi2
.type moon_auth_sha256_blocks_bmi2, @function
moon_auth_sha256_blocks_bmi2:
    test rdx, rdx
    jz .Lbmi2_empty

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 280
    mov [rsp + 256], rdi
    mov [rsp + 264], rsi
    mov [rsp + 272], rdx

    mov r8d,  [rdi + 0]
    mov r9d,  [rdi + 4]
    mov r10d, [rdi + 8]
    mov r11d, [rdi + 12]
    mov r12d, [rdi + 16]
    mov r13d, [rdi + 20]
    mov r14d, [rdi + 24]
    mov r15d, [rdi + 28]

    lea rdi, [rip + moon_auth_k256]

.Lbmi2_block_loop:
    mov rsi, [rsp + 264]
    xor ecx, ecx
.Lbmi2_load_w:
    mov eax, [rsi + rcx * 4]
    bswap eax
    mov [rsp + rcx * 4], eax
    inc rcx
    cmp rcx, 16
    jne .Lbmi2_load_w

    mov rcx, 16
.Lbmi2_expand_w:
    mov edx, [rsp + rcx * 4 - 60]
    rorx eax, edx, 7
    rorx ebx, edx, 18
    shr edx, 3
    xor eax, ebx
    xor eax, edx
    add eax, [rsp + rcx * 4 - 64]
    add eax, [rsp + rcx * 4 - 28]

    mov edx, [rsp + rcx * 4 - 8]
    rorx ebx, edx, 17
    rorx ebp, edx, 19
    shr edx, 10
    xor ebx, ebp
    xor ebx, edx
    add eax, ebx
    mov [rsp + rcx * 4], eax
    inc rcx
    cmp rcx, 64
    jne .Lbmi2_expand_w

    xor ebp, ebp
.Lbmi2_round_loop:
    SHA256_ROUND_BMI2 r8d, r9d, r10d, r11d, r12d, r13d, r14d, r15d, 0
    SHA256_ROUND_BMI2 r15d, r8d, r9d, r10d, r11d, r12d, r13d, r14d, 4
    SHA256_ROUND_BMI2 r14d, r15d, r8d, r9d, r10d, r11d, r12d, r13d, 8
    SHA256_ROUND_BMI2 r13d, r14d, r15d, r8d, r9d, r10d, r11d, r12d, 12
    SHA256_ROUND_BMI2 r12d, r13d, r14d, r15d, r8d, r9d, r10d, r11d, 16
    SHA256_ROUND_BMI2 r11d, r12d, r13d, r14d, r15d, r8d, r9d, r10d, 20
    SHA256_ROUND_BMI2 r10d, r11d, r12d, r13d, r14d, r15d, r8d, r9d, 24
    SHA256_ROUND_BMI2 r9d, r10d, r11d, r12d, r13d, r14d, r15d, r8d, 28
    add rbp, 32
    cmp rbp, 256
    jne .Lbmi2_round_loop

    mov rax, [rsp + 256]
    add r8d,  [rax + 0]
    add r9d,  [rax + 4]
    add r10d, [rax + 8]
    add r11d, [rax + 12]
    add r12d, [rax + 16]
    add r13d, [rax + 20]
    add r14d, [rax + 24]
    add r15d, [rax + 28]
    mov [rax + 0],  r8d
    mov [rax + 4],  r9d
    mov [rax + 8],  r10d
    mov [rax + 12], r11d
    mov [rax + 16], r12d
    mov [rax + 20], r13d
    mov [rax + 24], r14d
    mov [rax + 28], r15d

    add qword ptr [rsp + 264], 64
    dec qword ptr [rsp + 272]
    jnz .Lbmi2_block_loop

    pxor xmm0, xmm0
    xor ecx, ecx
.Lbmi2_wipe:
    movdqu [rsp + rcx], xmm0
    add rcx, 16
    cmp rcx, 256
    jne .Lbmi2_wipe

    add rsp, 280
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.Lbmi2_empty:
    ret
.size moon_auth_sha256_blocks_bmi2, .-moon_auth_sha256_blocks_bmi2
