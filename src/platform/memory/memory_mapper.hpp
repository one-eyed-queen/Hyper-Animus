// SPDX-License-Identifier: MIT
//
// safe host-side access to an arbitrary physical address.
//
// Our EPT/NPT identity map means guest physical address == host physical
// address, so this doubles as "read/write guest physical memory" for hook
// and policy code. Maps the target range in on demand via MmMapIoSpace and
// tears the mapping down immediately after the copy - a page-table edit
// plus a TLB flush per call, and it assumes the target page is already
// locked/non-paged. MmMapIoSpace is documented as callable up to and
// including DISPATCH_LEVEL, so this is safe (if not cheap) to call from a
// VM-exit handler too. Read_Physical_Safe below is the same function
// under a name that documents a DISPATCH_LEVEL call site's intent - there
// used to be a second, MmCopyMemory-based implementation here on the
// theory that it was both cheaper and callable at any IRQL; it was
// neither (MmCopyMemory's documented ceiling is APC_LEVEL, below
// DISPATCH_LEVEL, and it requires Windows 8.1+, this project's minimum
// target is Windows 7) - see Read_Physical_Safe's own comment.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"

namespace animus::mem {

// Reads cbSize bytes starting at the physical address paSrc into pDst.
// Returns false if the mapping fails; pDst is left untouched in that case.
inline bool Read_Physical(Paddr paSrc, void* pDst, SIZE_T cbSize) {
    if (!pDst || cbSize == 0) return false;

    PHYSICAL_ADDRESS oPa;
    oPa.QuadPart = static_cast<LONGLONG>(paSrc);

    void* pMapped = MmMapIoSpace(oPa, cbSize, MmNonCached);
    if (!pMapped) return false;

    RtlCopyMemory(pDst, pMapped, cbSize);
    MmUnmapIoSpace(pMapped, cbSize);
    return true;
}

// Writes cbSize bytes from pSrc to the physical address paDst.
inline bool Write_Physical(Paddr paDst, const void* pSrc, SIZE_T cbSize) {
    if (!pSrc || cbSize == 0) return false;

    PHYSICAL_ADDRESS oPa;
    oPa.QuadPart = static_cast<LONGLONG>(paDst);

    void* pMapped = MmMapIoSpace(oPa, cbSize, MmNonCached);
    if (!pMapped) return false;

    RtlCopyMemory(pMapped, pSrc, cbSize);
    MmUnmapIoSpace(pMapped, cbSize);
    return true;
}

// paPage / pDstPage must be PAGE_SIZE-aligned and PAGE_SIZE bytes respectively.
inline bool Read_Physical_Page(Paddr paPage, void* pDstPage) {
    return Read_Physical(paPage, pDstPage, PAGE_SIZE);
}

inline bool Write_Physical_Page(Paddr paPage, const void* pSrcPage) {
    return Write_Physical(paPage, pSrcPage, PAGE_SIZE);
}

// DISPATCH_LEVEL-safe physical read for VM-exit hot paths (e.g. the
// syscall-hook #UD handler peeking at a guest instruction's opcode
// bytes). This used to call MmCopyMemory(MM_COPY_MEMORY_PHYSICAL) on the
// theory that it's callable at any IRQL - that was wrong. Microsoft's own
// documented IRQL requirement for MmCopyMemory is <= APC_LEVEL, which is
// below DISPATCH_LEVEL, so calling it from a VM-exit handler was a real
// IRQL-contract violation (and MmCopyMemory is Windows 8.1+, inconsistent
// with this project's Windows 7 target). MmMapIoSpace, by contrast, really
// is documented callable up to and including DISPATCH_LEVEL - see
// Read_Physical above - so this is just Read_Physical under a name that
// documents the caller's IRQL intent at each DISPATCH_LEVEL call site.
// There is no cheaper DISPATCH-safe primitive for arbitrary physical
// memory that Microsoft actually sanctions; the map/copy/unmap cost is
// the real price of correctness here, not a shortcut worth optimizing
// away for a debugger/research tool.
inline bool Read_Physical_Safe(Paddr paSrc, void* pDst, SIZE_T cbSize) {
    return Read_Physical(paSrc, pDst, cbSize);
}

} // namespace animus::mem
