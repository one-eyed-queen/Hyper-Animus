// SPDX-License-Identifier: MIT
#include "lbr.hpp"

#ifdef _KERNEL_MODE
#include <intrin.h>
#endif

namespace animus::trace {

// Intel MSR indices for the architectural LBR stack. These are the
// model-specific indices common to Skylake+ (IA32_LBR_x_FROM/TO_IP);
// older models use different MSR ranges but the architectural LBR CPUID
// leaf (1AH) advertises the depth, so this table covers the common case.
// AMD uses the DBGCTL/BR_FROM/BR_TO MSRs directly (the VMCB LBR virt
// makes them guest-visible), not an array.
namespace {
constexpr u32 MSR_DEBUGCTL     = 0x1D9;
constexpr u32 MSR_LBR_TOS      = 0x1C9;
constexpr u32 MSR_LBR_FROM_BASE = 0x680;
constexpr u32 MSR_LBR_TO_BASE   = 0x6C0;
constexpr u32 LBR_DEPTH = 32;
} // namespace

void Lbr_Enable(LbrRing& rRing) {
    rRing.bEnabled = true;
    rRing.u32Head = 0;
    rRing.u32Count = 0;
#ifdef _KERNEL_MODE
    // Set DebugCtl.LBR (bit 0)
    u64 u64Ctl = __readmsr(MSR_DEBUGCTL);
    u64Ctl |= 1;
    __writemsr(MSR_DEBUGCTL, u64Ctl);
#endif
}

void Lbr_Disable(LbrRing& rRing) {
    rRing.bEnabled = false;
#ifdef _KERNEL_MODE
    u64 u64Ctl = __readmsr(MSR_DEBUGCTL);
    u64Ctl &= ~1ull;
    __writemsr(MSR_DEBUGCTL, u64Ctl);
#endif
}

void Lbr_Drain(LbrRing& rRing) {
    if (!rRing.bEnabled) return;

#ifdef _KERNEL_MODE
    const u64 u64Tos = __readmsr(MSR_LBR_TOS);
    const u32 u32Tos = static_cast<u32>(u64Tos) % LBR_DEPTH;

    // Read the LBR stack from TOS backwards (most recent first),
    // push into the ring oldest-first so the ring's head advances
    // in chronological order.
    for (u32 i = 0; i < LBR_DEPTH; ++i) {
        const u32 u32Idx = (u32Tos + LBR_DEPTH - i) % LBR_DEPTH;
        const u64 u64From = __readmsr(MSR_LBR_FROM_BASE + u32Idx);
        const u64 u64To   = __readmsr(MSR_LBR_TO_BASE + u32Idx);
        if (u64From == 0 && u64To == 0) continue;

        rRing.aEntries[rRing.u32Head].u64From = u64From;
        rRing.aEntries[rRing.u32Head].u64To   = u64To;
        rRing.u32Head = (rRing.u32Head + 1) % LBR_MAX_ENTRIES;
        if (rRing.u32Count < LBR_MAX_ENTRIES) ++rRing.u32Count;
    }
#endif
}

u32 Lbr_Read(const LbrRing& rRing, LbrEntry* pOut, u32 u32Max) {
    const u32 u32Count = (rRing.u32Count < u32Max) ? rRing.u32Count : u32Max;
    // Read oldest first
    const u32 u32Start = (rRing.u32Head + LBR_MAX_ENTRIES - rRing.u32Count) % LBR_MAX_ENTRIES;
    for (u32 i = 0; i < u32Count; ++i) {
        pOut[i] = rRing.aEntries[(u32Start + i) % LBR_MAX_ENTRIES];
    }
    return u32Count;
}

void Lbr_Clear(LbrRing& rRing) {
    rRing.u32Head = 0;
    rRing.u32Count = 0;
}

} // namespace animus::trace
