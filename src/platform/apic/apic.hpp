// SPDX-License-Identifier: MIT
//
// APIC mode detection and IPI delivery.
//
// Detects xAPIC vs x2APIC at init time and provides NMI/IPI helpers.
// Patterns drawn from educational hypervisor references (paraphrased).
#pragma once

#include "../../shared/types.hpp"
#include "../../arch/x86/msr_defs.hpp"
#include "../../platform/cpu/msr.hpp"

namespace animus::apic {

enum class ApicMode : u8 {
    DISABLED = 0,
    XAPIC    = 1,
    X2APIC   = 2,
};

inline ApicMode Detect_Mode() {
    const u64 u64Base = cpu::Read_Msr(x86::IA32_APIC_BASE);
    if (!(u64Base & x86::APIC_BASE_ENABLE))
        return ApicMode::DISABLED;
    if (u64Base & x86::APIC_BASE_X2APIC)
        return ApicMode::X2APIC;
    return ApicMode::XAPIC;
}

inline u64 Apic_Base_Address() {
    return cpu::Read_Msr(x86::IA32_APIC_BASE) & x86::APIC_BASE_ADDR_MASK;
}

inline bool Is_Bsp() {
    return !!(cpu::Read_Msr(x86::IA32_APIC_BASE) & x86::APIC_BASE_BSP);
}

// x2APIC MSR offsets (MSR base = 0x800).
namespace x2 {
    constexpr u32 MSR_BASE   = 0x800;
    constexpr u32 MSR_APICID = MSR_BASE + 0x02;
    constexpr u32 MSR_EOI    = MSR_BASE + 0x0B;
    constexpr u32 MSR_ICR    = MSR_BASE + 0x30;
    constexpr u32 MSR_SELF_IPI = MSR_BASE + 0x3F;
}

// ICR bit layout (shared between xAPIC MMIO and x2APIC MSR).
namespace icr {
    constexpr u32 DELIVERY_FIXED = 0u << 8;
    constexpr u32 DELIVERY_NMI   = 4u << 8;
    constexpr u32 DELIVERY_INIT  = 5u << 8;
    constexpr u32 DEST_PHYSICAL  = 0u << 11;
    constexpr u32 DEST_LOGICAL   = 1u << 11;
    constexpr u32 LEVEL_ASSERT   = 1u << 14;
    constexpr u32 SHORTHAND_NONE = 0u << 18;
    constexpr u32 SHORTHAND_SELF = 1u << 18;
    constexpr u32 SHORTHAND_ALL  = 2u << 18;
    constexpr u32 SHORTHAND_ALL_EX_SELF = 3u << 18;
}

// Send an NMI to all processors except self (for intercept broadcast).
// x2APIC: single MSR write. xAPIC: MMIO write to ICR (requires mapping).
inline void Send_Nmi_All_Ex_Self() {
    const ApicMode eMode = Detect_Mode();
    if (eMode == ApicMode::X2APIC) {
        const u64 u64Icr = static_cast<u64>(
            icr::DELIVERY_NMI | icr::LEVEL_ASSERT | icr::SHORTHAND_ALL_EX_SELF);
        cpu::Write_Msr(x2::MSR_ICR, u64Icr);
    }
    // xAPIC path requires MMIO - callers that need it must map Apic_Base_Address()
    // and perform the 32-bit write to ICR_HIGH (0x310) then ICR_LOW (0x300).
}

// Send a self-IPI with the given vector (x2APIC only).
inline void Send_Self_Ipi(u8 u8Vector) {
    if (Detect_Mode() == ApicMode::X2APIC)
        cpu::Write_Msr(x2::MSR_SELF_IPI, u8Vector);
}

} // namespace animus::apic
