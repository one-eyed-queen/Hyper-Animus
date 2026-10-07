// SPDX-License-Identifier: MIT
//
// WDK 10.0.26100 KM-header gaps.
//
// Two documented kernel APIs this project calls are exported by
// ntoskrnl.exe but are not declared by the 26100 WDK headers anymore:
//
//   KeGenericCallDpc / KeSignalCallDpcDone / KeSignalCallDpcSynchronize
//     declared in no header under Include\10.0.26100.0 (grepped the whole
//     tree), still exported - `dumpbin /exports ntoskrnl.exe` shows
//     ordinals 1285 / 1471 / 1472. Prototypes below match the documented
//     signatures.
//
//   MmGetNumberOfPhysicalPages
//     not exported at all on this build (no MmGetNumberOf* in the export
//     table), so it cannot be linked even with a hand-written prototype.
//     Reimplemented on top of MmGetPhysicalMemoryRanges, which IS exported
//     (ordinal 1583).
//
// Include only from kernel-mode translation units.
#pragma once

#include <ntddk.h>

#ifndef PAGE_SHIFT
#  define PAGE_SHIFT 12
#endif

extern "C" {
NTKERNELAPI VOID KeGenericCallDpc(PKDEFERRED_ROUTINE Routine, PVOID Context);
NTKERNELAPI VOID KeSignalCallDpcDone(PVOID SystemArgument1);
NTKERNELAPI VOID KeSignalCallDpcSynchronize(PVOID SystemArgument2);
}

namespace animus::wdkcompat {

// Total pages across the physical-memory ranges the kernel reports.
// MmGetPhysicalMemoryRanges returns a pool block terminated by an
// all-zero descriptor; it must be released with ExFreePool.
inline u64 Physical_Page_Count() {
    auto* pRanges = MmGetPhysicalMemoryRanges();
    if (pRanges == nullptr)
        return 0;

    u64 u64Pages = 0;
    for (auto* p = pRanges; p->NumberOfBytes.QuadPart != 0; ++p)
        u64Pages += static_cast<u64>(p->NumberOfBytes.QuadPart >> PAGE_SHIFT);

    ExFreePool(pRanges);
    return u64Pages;
}

// Highest physical address present in the kernel's memory ranges, i.e.
// max(BaseAddress + NumberOfBytes). This is NOT the same as
// Physical_Page_Count() * PAGE_SIZE: physical memory is sparse (the sub-4GB
// MMIO/PCI hole, RAM remapped above 4GB), so on any machine with >4GB of RAM
// the top of RAM sits well above (page_count * PAGE_SIZE). An identity map
// sized from the page count therefore leaves the high RAM above that figure
// unmapped - a guest touch of it faults EPT/NPT and (pre-fix) tore the LP down.
// Size the identity map from this instead so it spans all real RAM.
inline u64 Highest_Physical_Address() {
    auto* pRanges = MmGetPhysicalMemoryRanges();
    if (pRanges == nullptr)
        return 0;

    u64 u64Top = 0;
    for (auto* p = pRanges; p->NumberOfBytes.QuadPart != 0; ++p) {
        const u64 u64End = static_cast<u64>(p->BaseAddress.QuadPart) +
                           static_cast<u64>(p->NumberOfBytes.QuadPart);
        if (u64End > u64Top)
            u64Top = u64End;
    }

    ExFreePool(pRanges);
    return u64Top;
}

} // namespace animus::wdkcompat
