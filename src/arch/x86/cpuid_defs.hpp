// SPDX-License-Identifier: MIT
//
// CPUID leaf numbers and feature-bit positions.
#pragma once

#include "../../shared/types.hpp"
#include <intrin.h>

namespace animus::x86 {

// Leaves
constexpr u32 CPUID_VENDOR           = 0x0;
constexpr u32 CPUID_FEATURES         = 0x1;         // ECX[5]=VMX, ECX[31]=hypervisor
constexpr u32 CPUID_EXT_FEATURES     = 0x80000001;  // ECX[2]=SVM
constexpr u32 CPUID_SVM_FEATURES     = 0x8000000A;  // EDX[0]=NP, EBX=#ASID
constexpr u32 CPUID_HV_VENDOR        = 0x40000000;  // hypervisor vendor string

constexpr u32 CPUID_ADDR_SIZE         = 0x80000008;  // EAX[7:0]=phys bits, EAX[15:8]=virt bits

// Feature-bit positions
constexpr unsigned CPUID_FEATURES_ECX_VMX        = 5;
constexpr unsigned CPUID_FEATURES_ECX_HYPERVISOR = 31;
constexpr unsigned CPUID_EXT_ECX_SVM             = 2;
constexpr unsigned CPUID_SVM_EDX_NP              = 0;
constexpr unsigned CPUID_SVM_EDX_NRIPS           = 3;

// Address width from CPUID 0x80000008.
struct AddrWidth {
    u8 u8PhysBits;   // MAXPHYADDR - physical address bits (typically 36-52)
    u8 u8VirtBits;   // virtual address bits (typically 48 or 57 with LA57)
};

inline AddrWidth Query_Addr_Width() {
    int regs[4] = {};
    __cpuid(regs, static_cast<int>(CPUID_ADDR_SIZE));
    AddrWidth o;
    o.u8PhysBits = static_cast<u8>(regs[0] & 0xFF);
    o.u8VirtBits = static_cast<u8>((regs[0] >> 8) & 0xFF);
    if (o.u8PhysBits == 0) o.u8PhysBits = 36;  // fallback for ancient CPUs
    if (o.u8VirtBits == 0) o.u8VirtBits = 48;
    return o;
}

} // namespace animus::x86
