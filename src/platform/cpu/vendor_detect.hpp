// SPDX-License-Identifier: MIT
//
// CPU vendor + present-hypervisor detection.
#pragma once

#include "cpuid.hpp"
#include "../../shared/vendor_id.hpp"
#include "../../shared/bits.hpp"
#include "../../arch/x86/cpuid_defs.hpp"

namespace animus::cpu {

// Detect vendor from CPUID.0 (EBX-EDX-ECX order).
inline Vendor Detect_Vendor() {
    const auto oId = Cpuid(x86::CPUID_VENDOR);
    // "Genu" "ineI" "ntel"
    if (oId.u32Ebx == 0x756e6547 && oId.u32Edx == 0x49656e69 && oId.u32Ecx == 0x6c65746e)
        return Vendor::INTEL;
    // "Auth" "enti" "cAMD"
    if (oId.u32Ebx == 0x68747541 && oId.u32Edx == 0x69746e65 && oId.u32Ecx == 0x444d4163)
        return Vendor::AMD;
    return Vendor::UNKNOWN;
}

// CPUID.1:ECX[31] - a hypervisor is already running under us.
inline bool Hypervisor_Present() {
    return Test_Bit(Cpuid(x86::CPUID_FEATURES).u32Ecx, x86::CPUID_FEATURES_ECX_HYPERVISOR);
}

} // namespace animus::cpu
