; SPDX-License-Identifier: MIT
;
; Hyper Animus - VMX guest entry / exit / teardown (MASM x64).
;
; VmxState layout (must match vmx_backend.cpp):
;   +0x00  aGuestGprs[16]   ; 128 bytes: RAX=0, RCX=8, RDX=10h, RBX=18h,
;                            ;   _=20h, RBP=28h, RSI=30h, RDI=38h,
;                            ;   R8=40h..R15=78h
;   +0x80  u64GuestRip
;   +0x88  u64GuestRsp
;   +0x90  u64GuestRflags
;   +0x98  u64ExitVm         ; nonzero = teardown requested
;
; Host stack layout (set during Setup_Vcpu):
;   [host_stack_top]  = VmxState*   (16-byte aligned)

EXTERN Handle_Vmx_Exit:PROC

; VMCS field encodings used by this stub.
VMCS_GUEST_RSP      EQU 681Ch
VMCS_GUEST_RIP      EQU 681Eh
VMCS_GUEST_RFLAGS   EQU 6820h

.code

;----------------------------------------------------------------------
; bool Asm_Vmx_Launch(VmxState* pState)
;
; Writes guest RIP/RSP/RFLAGS into the VMCS, then executes VMLAUNCH.
; On success the guest resumes at Vmx_Guest_Entry below and this
; function "returns" 0 (in guest mode). On failure returns 1.
;----------------------------------------------------------------------
Asm_Vmx_Launch PROC
    pushfq
    push    rbx
    push    rbp
    push    rdi
    push    rsi
    push    r12
    push    r13
    push    r14
    push    r15

    ; Write guest RFLAGS = current RFLAGS (captured by pushfq).
    mov     rax, [rsp + 40h]        ; 8 pushes above = 40h bytes to RFLAGS
    mov     rdx, rax
    mov     ecx, VMCS_GUEST_RFLAGS
    vmwrite rcx, rdx

    ; Guest RSP = current RSP (includes our pushed regs).
    mov     rdx, rsp
    mov     ecx, VMCS_GUEST_RSP
    vmwrite rcx, rdx

    ; Guest RIP = Vmx_Guest_Entry label.
    lea     rdx, [Vmx_Guest_Entry]
    mov     ecx, VMCS_GUEST_RIP
    vmwrite rcx, rdx

    vmlaunch

    ; VMLAUNCH failed - CF=1 or ZF=1.
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    popfq
    mov     eax, 1
    ret

Vmx_Guest_Entry:
    ; VMLAUNCH succeeded. We are now in VMX non-root mode.
    ; RSP = what we wrote (after pushes), stack has our saved regs.
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    popfq
    xor     eax, eax            ; return 0 = success
    ret

Asm_Vmx_Launch ENDP

;----------------------------------------------------------------------
; Asm_Vmx_Exit_Handler - VMCS host RIP points here.
;
; On VM-exit the CPU loads host RSP from the VMCS. We stored a VmxState*
; at [host_stack_top]. All GP registers contain guest values.
;----------------------------------------------------------------------
Asm_Vmx_Exit_Handler PROC
    ; [RSP] = VmxState*   (placed there by Setup_Vcpu)
    ; All GP regs = guest values.

    push    rcx                         ; save guest RCX
    mov     rcx, [rsp + 8]             ; VmxState*

    ; Save guest GP regs into VmxState->aGuestGprs.
    mov     [rcx + 00h], rax            ; RAX
    pop     rax
    mov     [rcx + 08h], rax            ; RCX (was guest RCX)
    mov     [rcx + 10h], rdx            ; RDX
    mov     [rcx + 18h], rbx            ; RBX
    mov     [rcx + 28h], rbp            ; RBP
    mov     [rcx + 30h], rsi            ; RSI
    mov     [rcx + 38h], rdi            ; RDI
    mov     [rcx + 40h], r8
    mov     [rcx + 48h], r9
    mov     [rcx + 50h], r10
    mov     [rcx + 58h], r11
    mov     [rcx + 60h], r12
    mov     [rcx + 68h], r13
    mov     [rcx + 70h], r14
    mov     [rcx + 78h], r15

    ; Call C handler: bool Handle_Vmx_Exit(VmxState*)
    ; RCX = first arg = VmxState*
    sub     rsp, 20h                    ; shadow space (RSP now 16-aligned)
    call    Handle_Vmx_Exit
    add     rsp, 20h

    test    al, al
    jz      @@teardown

    ; --- Resume guest: restore GP regs, VMRESUME ---
    mov     rcx, [rsp]                  ; reload VmxState*
    mov     rax, [rcx + 00h]
    mov     rdx, [rcx + 10h]
    mov     rbx, [rcx + 18h]
    mov     rbp, [rcx + 28h]
    mov     rsi, [rcx + 30h]
    mov     rdi, [rcx + 38h]
    mov     r8,  [rcx + 40h]
    mov     r9,  [rcx + 48h]
    mov     r10, [rcx + 50h]
    mov     r11, [rcx + 58h]
    mov     r12, [rcx + 60h]
    mov     r13, [rcx + 68h]
    mov     r14, [rcx + 70h]
    mov     r15, [rcx + 78h]
    mov     rcx, [rcx + 08h]           ; guest RCX last
    vmresume
    ; VMRESUME failure = fatal; should not happen.
    int     3

@@teardown:
    ; C handler set u64GuestRip / u64GuestRsp, did VMXOFF + cleared CR4.VMXE.
    ; Switch back to the guest context (which is the DPC's context).
    mov     rcx, [rsp]                  ; VmxState*
    mov     rsp, [rcx + 88h]           ; guest RSP
    push    qword ptr [rcx + 80h]      ; push guest RIP as return addr

    ; Restore all GP regs.
    mov     rax, [rcx + 00h]
    mov     rdx, [rcx + 10h]
    mov     rbx, [rcx + 18h]
    mov     rbp, [rcx + 28h]
    mov     rsi, [rcx + 30h]
    mov     rdi, [rcx + 38h]
    mov     r8,  [rcx + 40h]
    mov     r9,  [rcx + 48h]
    mov     r10, [rcx + 50h]
    mov     r11, [rcx + 58h]
    mov     r12, [rcx + 60h]
    mov     r13, [rcx + 68h]
    mov     r14, [rcx + 70h]
    mov     r15, [rcx + 78h]
    mov     rcx, [rcx + 08h]           ; RCX last
    ret                                 ; pops guest RIP -> continues in DPC

Asm_Vmx_Exit_Handler ENDP

;----------------------------------------------------------------------
; void Asm_Vmcall()  - issues VMCALL to request hypervisor teardown.
;----------------------------------------------------------------------
Asm_Vmcall PROC
    vmcall
    ret
Asm_Vmcall ENDP

;----------------------------------------------------------------------
; u64 Asm_Vmcall_Flush_Ept()  - issues a keyed HC_FLUSH_EPT hypercall
; (RCX = HYPERCALL_KEY "ANIMUSHC", RDX = HC_FLUSH_EPT = 3; see
; core/hypercall/hypercall.hpp - kept in sync by hand since this file
; cannot #include the C++ enum).
;
; VMCALL always causes a VM exit (there is no execution control that
; disables it), so this is synchronous: by the time it returns, this exact
; LP's root-mode exit handler has already run the real INVEPT for this LP
; (see the HC_FLUSH_EPT case in Dispatch()). RAX comes back holding the
; HypercallResult via the normal post-VMRESUME GPR reload; nothing extra
; needed here.
;----------------------------------------------------------------------
Asm_Vmcall_Flush_Ept PROC
    mov     rcx, 0414E494D55534843h
    mov     rdx, 3
    vmcall
    ret
Asm_Vmcall_Flush_Ept ENDP

;----------------------------------------------------------------------
; void Asm_Invept(u64 type, const void* descriptor)
;
; Invalidates EPT-derived translations. type=1 single-context, type=2 all.
; Must be called in VMX root mode.
;----------------------------------------------------------------------
Asm_Invept PROC
    ; invept rcx, oword ptr [rdx]  (manual encoding for MASM compat)
    db 66h, 0Fh, 38h, 80h, 0Ah
    ret
Asm_Invept ENDP

;----------------------------------------------------------------------
; void Asm_Invvpid(u64 type, const void* descriptor)
;
; Invalidates VPID-tagged translations.
; type=0 individual address, type=1 single-context, type=2 all-contexts,
; type=3 single-context-retaining-globals.
;----------------------------------------------------------------------
Asm_Invvpid PROC
    ; invvpid rcx, oword ptr [rdx]
    db 66h, 0Fh, 38h, 81h, 0Ah
    ret
Asm_Invvpid ENDP

END
