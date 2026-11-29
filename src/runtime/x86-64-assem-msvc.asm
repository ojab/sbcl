INCLUDE msvc-asm.inc

EXTERN all_threads:QWORD
EXTERN gc_card_mark:QWORD
EXTERN linkage_space:QWORD
EXTERN aggressive_scrub_control_stack:DWORD
EXTERN cpuid_fn1_ecx:DWORD
EXTERN callback_wrapper_trampoline_c:PROC

PUBLIC call_into_lisp_first_time_
PUBLIC lspmain
PUBLIC call_into_lisp_
PUBLIC funcall_alien_callback
PUBLIC fun_end_breakpoint_guts
PUBLIC fun_end_breakpoint_trap
PUBLIC fun_end_breakpoint_end
PUBLIC do_pending_interrupt
PUBLIC handle_global_safepoint_violation
PUBLIC handle_csp_safepoint_violation
PUBLIC post_signal_tramp
PUBLIC arch_scrub_control_stack
PUBLIC callback_wrapper_trampoline
PUBLIC sbcl_msvc_frame_address
PUBLIC sbcl_msvc_fnstsw
PUBLIC sbcl_msvc_fnstenv
PUBLIC sbcl_msvc_fldenv
PUBLIC sbcl_msvc_fldcw
PUBLIC sbcl_msvc_fnclex
PUBLIC sbcl_msvc_fninit
PUBLIC sbcl_msvc_pending_interrupt

.code

PUSH_C_NONVOLATILE_REGS MACRO
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi
    push rsi
ENDM

POP_C_NONVOLATILE_REGS MACRO
    pop rsi
    pop rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
ENDM

call_into_lisp_first_time_:
lspmain:
    push rbp
    mov rbp, rsp
    mov rax, QWORD PTR all_threads
    mov rsp, QWORD PTR [rax + THREAD_CONTROL_STACK_END_OFFSET]
    jmp Lstack

call_into_lisp_:
    mov rax, rbp
    push rbp
    mov rbp, rsp
Lstack:
    push r15
    mov r15, rax
    PUSH_C_NONVOLATILE_REGS

    mov r13, r9
    push rcx
    push rdx
    push r8
    pop rcx
    pop rbx
    pop rax

    xor rdx, rdx
    xor rdi, rdi
    xor rsi, rsi
    cmp rcx, 2
    je Ltwo
    cmp rcx, 1
    je Lone
    jl Lzero
    mov rdx, QWORD PTR [rbx + 16]
Ltwo:
    mov rsi, QWORD PTR [rbx + 8]
Lone:
    mov rdi, QWORD PTR [rbx]
Lzero:
    shl rcx, N_FIXNUM_TAG_BITS

    push rbp
    push rbp
    mov rbp, rsp
Lcall:
    mov r12, QWORD PTR gc_card_mark
    sub r12, NIL_CARDTABLE_DISP
    call QWORD PTR [rax + CLOSURE_FUN_OFFSET]

    jnc LsingleValue
    mov rsp, rbx
LsingleValue:
    mov rax, rdi
    POP_C_NONVOLATILE_REGS

    mov rbp, r15
    pop r15
    add rsp, 8
    ret

funcall_alien_callback:
    push rbp
    mov rbp, rsp
    PUSH_C_NONVOLATILE_REGS

    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    mov r13, r9
    mov rcx, 3 SHL N_FIXNUM_TAG_BITS

    push rbp
    push rbp
    mov rbp, rsp
    mov r12, QWORD PTR gc_card_mark
    sub r12, NIL_CARDTABLE_DISP
    mov rax, QWORD PTR linkage_space
    call QWORD PTR [rax + 8 * ENTER_ALIEN_CALLBACK_fname_index]

    POP_C_NONVOLATILE_REGS
    leave
    ret

fun_end_breakpoint_guts:
    jc multiple_value_return
    mov rbx, rsp
    sub rsp, 8
    mov rcx, 1 SHL N_FIXNUM_TAG_BITS
    mov rsi, r12
    mov rdx, r12
multiple_value_return:
fun_end_breakpoint_trap:
    db 0CCh
    db trap_FunEndBreakpoint
    hlt
fun_end_breakpoint_end:

do_pending_interrupt:
    db 0CCh
    db trap_PendingInterrupt
    ret

handle_global_safepoint_violation:
    db 0CCh
    db trap_GlobalSafepoint
    ret

handle_csp_safepoint_violation:
    db 0CCh
    db trap_CspSafepoint
    ret

post_signal_tramp:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbx
    pop rdx
    pop rcx
    pop rax
    popfq
    leave
    ret

arch_scrub_control_stack:
    mov r10, rdi
    mov rdi, rcx
    lea r9, [rdi + 64]
    mov eax, DWORD PTR aggressive_scrub_control_stack
    test eax, eax
    jnz Lhit_bottom
    mov rdi, rsp
    and rdi, -64
    cmp r9, rdi
    jbe Lhit_bottom
    mov eax, DWORD PTR cpuid_fn1_ecx
    test eax, 1 SHL 19
    jnz Lprobe_sse
Lprobe:
    mov rax, QWORD PTR [rdi - 64]
    or rax, QWORD PTR [rdi - 56]
    or rax, QWORD PTR [rdi - 48]
    or rax, QWORD PTR [rdi - 40]
    or rax, QWORD PTR [rdi - 32]
    or rax, QWORD PTR [rdi - 24]
    or rax, QWORD PTR [rdi - 16]
    or rax, QWORD PTR [rdi - 8]
    jz Lfound_clear
    sub rdi, 1024
    cmp r9, rdi
    ja Lprobe
    jmp Lhit_bottom
Lprobe_sse:
    movdqa xmm0, XMMWORD PTR [rdi - 64]
    por xmm0, XMMWORD PTR [rdi - 48]
    por xmm0, XMMWORD PTR [rdi - 32]
    por xmm0, XMMWORD PTR [rdi - 16]
    ptest xmm0, xmm0
    jz Lfound_clear
    sub rdi, 1024
    cmp r9, rdi
    ja Lprobe_sse
Lhit_bottom:
    lea rdi, [r9 - 64]
Lfound_clear:
    mov rcx, rsp
    sub rcx, rdi
    jbe Ldone
    shr rcx, 3
    xor eax, eax
    rep stosq
Ldone:
    mov rdi, r10
    ret

ALIGN 8
callback_wrapper_trampoline:
    jmp callback_wrapper_trampoline_c

sbcl_msvc_frame_address:
    mov rax, rbp
    ret

sbcl_msvc_fnstsw:
    fnstsw ax
    movzx eax, ax
    ret

sbcl_msvc_fnstenv:
    fnstenv [rcx]
    ret

sbcl_msvc_fldenv:
    fldenv [rcx]
    ret

sbcl_msvc_fldcw:
    fldcw WORD PTR [rcx]
    ret

sbcl_msvc_fnclex:
    fnclex
    ret

sbcl_msvc_fninit:
    fninit
    ret

sbcl_msvc_pending_interrupt:
    ud2
    db trap_PendingInterrupt

END
