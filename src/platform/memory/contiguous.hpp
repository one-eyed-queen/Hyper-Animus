// SPDX-License-Identifier: MIT
//
// physically contiguous memory for hardware-managed CPU regions.
//
// VMCS (Intel) and VMCB + host-save area (AMD) must reside in physically
// contiguous pages that do not cross a 4 KiB boundary. Use these wrappers
// instead of Pool_Alloc for those structures.
//
// MmAllocateContiguousMemorySpecifyCacheNode is used with WriteCombine
// disabled so the CPU cache type matches the MTRR/PAT expectations of the
// hardware. All allocations are 4 KiB-aligned by construction.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"

namespace animus::mem {

// Allocate cb bytes of physically contiguous, page-aligned, non-paged memory.
// Suitable for VMCS / VMCB regions. Returns nullptr on failure.
// The returned block is zero-initialised.
inline void* Contiguous_Alloc(SIZE_T cbSize) {
    PHYSICAL_ADDRESS oLow  = {};
    PHYSICAL_ADDRESS oHigh = {};
    PHYSICAL_ADDRESS oSkip = {};
    oHigh.QuadPart = MAXLONGLONG;
    oSkip.QuadPart = 0;

    void* pMem = MmAllocateContiguousMemorySpecifyCacheNode(
        cbSize, oLow, oHigh, oSkip, MmCached, MM_ANY_NODE_OK);
    if (pMem)
        RtlZeroMemory(pMem, cbSize);
    return pMem;
}

// Free memory returned by Contiguous_Alloc. Safe to call with nullptr.
inline void Contiguous_Free(void* pMem) {
    if (pMem)
        MmFreeContiguousMemory(pMem);
}

// Translate a kernel virtual address to its physical address.
inline Paddr Virt_To_Phys(const void* pVirt) {
    return static_cast<Paddr>(MmGetPhysicalAddress(const_cast<void*>(pVirt)).QuadPart);
}

// RAII wrapper for one contiguous allocation of a fixed size.
template<typename T, SIZE_T cbSize = sizeof(T)>
class ContiguousBox {
    static_assert(cbSize >= sizeof(T), "cbSize must cover T");
public:
    ContiguousBox() = default;

    static ContiguousBox Make() {
        ContiguousBox b;
        b.m_pMem = static_cast<T*>(Contiguous_Alloc(cbSize));
        return b;
    }

    ~ContiguousBox() { Reset(); }

    ContiguousBox(const ContiguousBox&)            = delete;
    ContiguousBox& operator=(const ContiguousBox&) = delete;

    ContiguousBox(ContiguousBox&& o) noexcept : m_pMem(o.m_pMem) { o.m_pMem = nullptr; }
    ContiguousBox& operator=(ContiguousBox&& o) noexcept {
        if (this != &o) { Reset(); m_pMem = o.m_pMem; o.m_pMem = nullptr; }
        return *this;
    }

    T*       Get()      const { return m_pMem; }
    T*       operator->()    { return m_pMem; }
    explicit operator bool() const { return m_pMem != nullptr; }

    // Physical address of the base - needed when programming hardware.
    Paddr    Phys()     const { return Virt_To_Phys(m_pMem); }

    T* Release() { T* p = m_pMem; m_pMem = nullptr; return p; }
    void Reset()  { Contiguous_Free(m_pMem); m_pMem = nullptr; }

private:
    T* m_pMem = nullptr;
};

} // namespace animus::mem
