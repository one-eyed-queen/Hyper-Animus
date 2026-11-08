// SPDX-License-Identifier: MIT
//
// Last Branch Record (LBR) capture. Enables LBR on the guest and
// drains the from/to pairs into a per-LP ring aligned to exit_trace.
//
// Intel: MSR_DEBUGCTL.LBR=1, then read LBR_TOS + LBR_FROM_IP[0..N-1]
//        / LBR_TO_IP[0..N-1] from the architectural LBR MSRs.
// AMD:   VMCB LBR Virtualization (VirtExtensions.LBRVirtualizationEnable=1),
//        then read MSR_DBGCTL_STATUS_REG/BR_FROM/BR_TO on exit.
//
// The exit handler calls Lbr_Drain() after each VM-exit when LBR is
// enabled; the user-mode Tenet exporter (src/trace/tenet_export.cpp)
// emits the branch pairs as `fb=0x..,tb=0x..` rows.
#pragma once

#include "../../shared/types.hpp"

namespace animus::trace {

constexpr u32 LBR_MAX_ENTRIES = 32;

struct LbrEntry {
    u64 u64From;
    u64 u64To;
};

struct LbrRing {
    LbrEntry aEntries[LBR_MAX_ENTRIES] = {};
    u32      u32Head = 0;
    u32      u32Count = 0;
    bool     bEnabled = false;
};

// Enable/disable LBR capture on the calling LP. The backend calls this
// from VCPU setup (Intel: set MSR_DEBUGCTL.LBR in the guest's MSR-load
// list; AMD: set VMCB LBR virt enable).
void Lbr_Enable(LbrRing& rRing);
void Lbr_Disable(LbrRing& rRing);

// Drain the hardware LBR stack into the ring. Called from the exit
// handler after each VM-exit when rRing.bEnabled is true.
void Lbr_Drain(LbrRing& rRing);

// Read all entries out of the ring (oldest first). Returns the count
// written to pOut (up to u32Max). Non-destructive — the ring is
// cleared separately by Lbr_Clear.
u32 Lbr_Read(const LbrRing& rRing, LbrEntry* pOut, u32 u32Max);

void Lbr_Clear(LbrRing& rRing);

} // namespace animus::trace
