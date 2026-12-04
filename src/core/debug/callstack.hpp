// SPDX-License-Identifier: MIT
//
// heuristic guest call-stack walker.
//
// scans the guest stack (RSP up) for qwords that look like return addrs:
// non-zero, canonical, pointing into an executable guest page. same
// "scan every slot" trick debuggers use when they don't have symbols/unwind
// info - it over- and under-reports (inlined/tail calls, weird prologues)
// but it's a decent first pass. idea from the HyperDbg callstack scan
// (GPL-3); code here is ours, reuses Translate_Gva/Read_Physical.
//
// IRQL: uses the default pfnRead (Read_Physical, MmMapIoSpace). that's fine
// up to DISPATCH_LEVEL but still not something you want on a hot exit path
// (page-table edit + TLB flush per call, and it wants the target pages
// locked). doesn't matter today - the only caller is the IOCTL handler at
// PASSIVE. if anything ever calls this from an exit handler, swap to
// Translate_Gva(cr3, va, Read_Physical_Safe) like Peek_Guest_Opcode does.
#pragma once

#include "../../shared/types.hpp"
#include "../../platform/memory/guest_va.hpp"

namespace animus::debug {

struct CallstackFrame {
    u64  u64StackAddr;
    u64  u64Value;
    bool bStackAddrValid;
    bool bLooksLikeCode;
};

static constexpr u32 CALLSTACK_MAX_FRAMES = 64;

// Walks u32Count qwords starting at u64StackVa (guest RSP) under u64Cr3.
// Writes up to CALLSTACK_MAX_FRAMES entries into pOut, returns the count
// actually written. A frame "looks like code" if its value is a canonical
// non-zero address that translates to an executable (non-NX) guest page.
inline u32 Walk_Guest_Callstack(u64 u64Cr3, u64 u64StackVa, u32 u32Count,
                                CallstackFrame* pOut) {
    if (!pOut || u32Count == 0)
        return 0;
    if (u32Count > CALLSTACK_MAX_FRAMES)
        u32Count = CALLSTACK_MAX_FRAMES;

    u32 u32Written = 0;
    for (u32 i = 0; i < u32Count; ++i) {
        const u64 u64SlotVa = u64StackVa + static_cast<u64>(i) * 8;
        auto& rFrame = pOut[u32Written];
        rFrame = {};
        rFrame.u64StackAddr = u64SlotVa;

        const mem::GvaTranslation tSlot = mem::Translate_Gva(u64Cr3, u64SlotVa);
        if (!tSlot.bValid) {
            rFrame.bStackAddrValid = false;
            ++u32Written;
            continue;
        }
        rFrame.bStackAddrValid = true;

        u64 u64Val = 0;
        if (!mem::Read_Physical(tSlot.paPhys, &u64Val, 8)) {
            ++u32Written;
            continue;
        }
        rFrame.u64Value = u64Val;

        // Canonical check: top 16 bits must be sign-extension of bit 47.
        const bool bCanonical =
            (u64Val != 0) &&
            (((u64Val >> 47) == 0) || ((u64Val >> 47) == 0x1FFFFull));
        if (bCanonical) {
            const mem::GvaTranslation tCode = mem::Translate_Gva(u64Cr3, u64Val);
            rFrame.bLooksLikeCode = tCode.bValid && !tCode.bNoExecute;
        }

        ++u32Written;
    }
    return u32Written;
}

} // namespace animus::debug
