.intel_syntax noprefix
.text

# Common entry reached from a per-probe stub.
# The per-probe stub has pushed an 8-byte slot containing the probe id.
# We save flags, all general registers and xmm0-xmm5, build a stable frame,
# call tracer_record(id, frame), then replace the id slot with the probe's
# continuation and return to it with every original register restored.
.globl tracer_common_entry
tracer_common_entry:
    pushfq
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    # Frame layout (from rsp after sub):
    # 0x00..0x5F xmm0..xmm5 (6 * 16 bytes)
    # 0x60 r15, 0x68 r14, 0x70 r13, 0x78 r12, 0x80 r11, 0x88 r10
    # 0x90 r9, 0x98 r8, 0xA0 rbp, 0xA8 rdi, 0xB0 rsi, 0xB8 rdx
    # 0xC0 rcx, 0xC8 rbx, 0xD0 rax, 0xD8 rflags
    # 0xE0 probe_id (8-byte stack slot from push imm32)
    # 0xE8 original [rsp] at probe site
    sub rsp, 0x60
    movdqu xmmword ptr [rsp + 0x00], xmm0
    movdqu xmmword ptr [rsp + 0x10], xmm1
    movdqu xmmword ptr [rsp + 0x20], xmm2
    movdqu xmmword ptr [rsp + 0x30], xmm3
    movdqu xmmword ptr [rsp + 0x40], xmm4
    movdqu xmmword ptr [rsp + 0x50], xmm5

    mov rdx, rsp
    mov ecx, dword ptr [rsp + 0xE0]
    mov rbx, rsp
    and rsp, -16
    sub rsp, 0x20
    call tracer_record
    mov rsp, rbx

    mov ecx, dword ptr [rsp + 0xE0]
    lea rax, [rip + g_tracer_continuations]
    mov rax, qword ptr [rax + rcx * 8]
    mov qword ptr [rsp + 0xE0], rax

    movdqu xmm0, xmmword ptr [rsp + 0x00]
    movdqu xmm1, xmmword ptr [rsp + 0x10]
    movdqu xmm2, xmmword ptr [rsp + 0x20]
    movdqu xmm3, xmmword ptr [rsp + 0x30]
    movdqu xmm4, xmmword ptr [rsp + 0x40]
    movdqu xmm5, xmmword ptr [rsp + 0x50]
    add rsp, 0x60

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    popfq
    ret
