; SPDX-License-Identifier: MIT
;
; Hyper Animus - segment selector / descriptor-table readers (MASM x64).

.code

Asm_Read_Es PROC
    xor     eax, eax
    mov     ax, es
    ret
Asm_Read_Es ENDP

Asm_Read_Cs PROC
    xor     eax, eax
    mov     ax, cs
    ret
Asm_Read_Cs ENDP

Asm_Read_Ss PROC
    xor     eax, eax
    mov     ax, ss
    ret
Asm_Read_Ss ENDP

Asm_Read_Ds PROC
    xor     eax, eax
    mov     ax, ds
    ret
Asm_Read_Ds ENDP

Asm_Read_Fs PROC
    xor     eax, eax
    mov     ax, fs
    ret
Asm_Read_Fs ENDP

Asm_Read_Gs PROC
    xor     eax, eax
    mov     ax, gs
    ret
Asm_Read_Gs ENDP

Asm_Read_Tr PROC
    xor     eax, eax
    str     ax
    ret
Asm_Read_Tr ENDP

Asm_Read_Ldtr PROC
    xor     eax, eax
    sldt    ax
    ret
Asm_Read_Ldtr ENDP

Asm_Sgdt PROC
    sgdt    [rcx]
    ret
Asm_Sgdt ENDP

Asm_Sidt PROC
    sidt    [rcx]
    ret
Asm_Sidt ENDP

END
