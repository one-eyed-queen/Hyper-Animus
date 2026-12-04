// SPDX-License-Identifier: MIT
//
// assembly helpers for reading segment selectors and descriptor
// table registers that have no MSVC x64 intrinsic.
#pragma once

#include "../../shared/types.hpp"

namespace animus::cpu {

extern "C" {
u16 Asm_Read_Es();
u16 Asm_Read_Cs();
u16 Asm_Read_Ss();
u16 Asm_Read_Ds();
u16 Asm_Read_Fs();
u16 Asm_Read_Gs();
u16 Asm_Read_Tr();
u16 Asm_Read_Ldtr();
void Asm_Sgdt(void* pOut);
void Asm_Sidt(void* pOut);
}

#pragma pack(push, 1)
struct DescTableReg {
    u16 u16Limit;
    u64 u64Base;
};
#pragma pack(pop)

} // namespace animus::cpu
