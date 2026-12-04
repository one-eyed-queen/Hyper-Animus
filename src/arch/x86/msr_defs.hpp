// SPDX-License-Identifier: MIT
//
// architectural MSR numbers (vendor-neutral + per-vendor).
// Values from Intel SDM Vol 4 / AMD APM Vol 2.
#pragma once

#include "../../shared/types.hpp"

namespace animus::x86 {

// Shared / Intel VMX
constexpr u32 IA32_APIC_BASE       = 0x1B;
constexpr u32 IA32_FEATURE_CONTROL = 0x3A;
constexpr u32 IA32_VMX_BASIC       = 0x480;
constexpr u32 IA32_EFER            = 0xC0000080;

// AMD SVM
constexpr u32 MSR_VM_CR       = 0xC0010114;
constexpr u32 MSR_VM_HSAVE_PA = 0xC0010117;

// Syscall/sysenter MSRs
constexpr u32 IA32_SYSENTER_CS    = 0x174;
constexpr u32 IA32_SYSENTER_ESP   = 0x175;
constexpr u32 IA32_SYSENTER_EIP   = 0x176;
constexpr u32 IA32_DEBUGCTL       = 0x1D9;
constexpr u32 IA32_PAT            = 0x277;

// Long-mode syscall MSRs
constexpr u32 IA32_STAR           = 0xC0000081;
constexpr u32 IA32_LSTAR          = 0xC0000082;
constexpr u32 IA32_CSTAR          = 0xC0000083;
constexpr u32 IA32_SFMASK         = 0xC0000084;
constexpr u32 IA32_FS_BASE        = 0xC0000100;
constexpr u32 IA32_GS_BASE        = 0xC0000101;
constexpr u32 IA32_KERNEL_GS_BASE = 0xC0000102;

// Bit fields
constexpr u64 FEATURE_CONTROL_LOCK             = 1ull << 0;
constexpr u64 FEATURE_CONTROL_VMX_OUTSIDE_SMX  = 1ull << 2;
constexpr u64 VM_CR_SVMDIS                     = 1ull << 4;
constexpr u64 EFER_SVME                        = 1ull << 12;
constexpr u64 EFER_LME                         = 1ull << 8;
constexpr u64 EFER_LMA                         = 1ull << 10;
constexpr u64 EFER_SCE                         = 1ull << 0;
constexpr u64 APIC_BASE_BSP                    = 1ull << 8;
constexpr u64 APIC_BASE_ENABLE                 = 1ull << 11;
constexpr u64 APIC_BASE_X2APIC                 = 1ull << 10;
constexpr u64 APIC_BASE_ADDR_MASK              = 0xFFFFF000ull;

} // namespace animus::x86
