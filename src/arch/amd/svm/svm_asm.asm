; SPDX-License-Identifier: MIT
;
; Hyper Animus - SVM guest entry / VMRUN loop / teardown (MASM x64).
;
; SvmState layout (must match svm_backend.cpp):
;   +0x00  aGuestGprs[16]   ; RAX=0, RCX=8, ..., R15=78h
;   +0x80  u64GuestRip
;   +0x88  u64GuestRsp
;   +0x90  u64GuestRflags
;   +0x98  u64ExitVm
;   +0xA0  paVmcb           ; VMCB physical address (consumed by VMRUN)
;   +0xA8  u64HostRsp       ; saved host RSP for teardown path
;
; VMRUN loads/saves only RAX/RSP/RIP plus system state to/from the VMCB.
; All other GP regs must be manually saved/restored around VMRUN.

EXTERN Handle_Svm_Exit:PROC

.code

;----------------------------------------------------------------------
; bool Asm_Svm_Run(SvmState* pState)
;
; Enters the VMRUN loop. Returns 0 when the C handler signals teardown.
; pState->paVmcb must hold the physical address of the VMCB.
; On first entry the VMCB guest RIP/RSP point to Svm_Guest_Entry and the
; caller's stack, so the guest "returns" here with success.
;----------------------------------------------------------------------
Asm_Svm_Run PROC
    push    rbx
    push    rbp
    push    rdi
    push    rsi
    push    r12
    push    r13
    push    r14
    push    r15
    push    rcx                         ; [RSP] = SvmState*

    ; Save host RSP so the C handler can store it for teardown context.
    mov     [rcx + 0A8h], rsp

    ; Write guest RSP into the VMCB for the first VMRUN.
    ; VMCB.oSave.u64Rsp is at VMCB + 0x5D8.
    ; pVmcbAsm is at SvmState + 0xB0.
    mov     rax, [rcx + 0B0h]          ; rax = pVmcb (virtual)
    mov     [rax + 5D8h], rsp          ; VMCB guest RSP = our current RSP

@@vmrun_loop:
    mov     rcx, [rsp]                  ; SvmState*

    ; Load guest GP regs (except RAX which VMRUN loads from VMCB).
    mov     r15, [rcx + 78h]
    mov     r14, [rcx + 70h]
    mov     r13, [rcx + 68h]
    mov     r12, [rcx + 60h]
    mov     r11, [rcx + 58h]
    mov     r10, [rcx + 50h]
    mov     r9,  [rcx + 48h]
    mov     r8,  [rcx + 40h]
    mov     rdi, [rcx + 38h]
    mov     rsi, [rcx + 30h]
    mov     rbp, [rcx + 28h]
    mov     rbx, [rcx + 18h]
    mov     rdx, [rcx + 10h]
    mov     rax, [rcx + 0A0h]          ; RAX = VMCB physical address
    mov     rcx, [rcx + 08h]           ; guest RCX (load last)

    vmrun   rax

    ; #VMEXIT: host RAX/RSP/RIP restored from host-save area.
    ; RAX = VMCB PA (host value); other GP regs = guest values.

    push    rcx                         ; save guest RCX
    mov     rcx, [rsp + 8]             ; SvmState* (one push above)

    ; Save guest GP regs (RAX is in VMCB, skip slot 0).
    pop     qword ptr [rcx + 08h]      ; guest RCX
    mov     [rcx + 10h], rdx
    mov     [rcx + 18h], rbx
    mov     [rcx + 28h], rbp
    mov     [rcx + 30h], rsi
    mov     [rcx + 38h], rdi
    mov     [rcx + 40h], r8
    mov     [rcx + 48h], r9
    mov     [rcx + 50h], r10
    mov     [rcx + 58h], r11
    mov     [rcx + 60h], r12
    mov     [rcx + 68h], r13
    mov     [rcx + 70h], r14
    mov     [rcx + 78h], r15

    ; Call C handler: bool Handle_Svm_Exit(SvmState*)
    sub     rsp, 20h
    call    Handle_Svm_Exit
    add     rsp, 20h

    test    al, al
    jnz     @@vmrun_loop

    ; Teardown: pop SvmState* and restore host callee-saved regs.
    pop     rcx                         ; discard SvmState*
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    xor     eax, eax                    ; return 0
    ret

Asm_Svm_Run ENDP

;----------------------------------------------------------------------
; Svm_Guest_Entry - VMCB guest RIP points here on first VMRUN.
;
; On the first entry the VMCB guest RSP == the caller's RSP (with all
; our pushed regs). We pop them and return 0 = "now in guest mode."
;----------------------------------------------------------------------
Svm_Guest_Entry PROC
    pop     rcx                         ; discard SvmState*
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    xor     eax, eax
    ret
Svm_Guest_Entry ENDP

;----------------------------------------------------------------------
; void Asm_Vmmcall()  - issues VMMCALL to request hypervisor teardown.
;----------------------------------------------------------------------
Asm_Vmmcall PROC
    vmmcall
    ret
Asm_Vmmcall ENDP

;----------------------------------------------------------------------
; u64 Asm_Vmmcall_Flush_Npt()  - issues a keyed HC_FLUSH_EPT hypercall.
; Same rationale as VMX's Asm_Vmcall_Flush_Ept: VMMCALL always traps too,
; so this is synchronous with that exact LP's own root-mode flush.
;----------------------------------------------------------------------
Asm_Vmmcall_Flush_Npt PROC
    mov     rcx, 0414E494D55534843h
    mov     rdx, 3
    vmmcall
    ret
Asm_Vmmcall_Flush_Npt ENDP

END
