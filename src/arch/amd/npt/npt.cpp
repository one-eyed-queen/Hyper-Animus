// SPDX-License-Identifier: MIT
#include "npt.hpp"
#include "../../../platform/memory/contiguous.hpp"
#include "../../../platform/wdk_compat.hpp"

namespace animus::amd {

NptSlat::~NptSlat() {
    Release();
}

void NptSlat::Release() {
    for (u32 i = 0; i < m_cTables; ++i)
        mem::Contiguous_Free(m_apTables[i]);
    m_cTables    = 0;
    m_u32GbCount = 0;
    m_paRoot     = 0;
}

u64* NptSlat::Alloc_Page(Paddr& rPa) {
    if (m_cTables >= MAX_TABLES)
        return nullptr;
    auto* p = static_cast<u64*>(mem::Contiguous_Alloc(PAGE_SIZE));
    if (!p)
        return nullptr;
    rPa = mem::Virt_To_Phys(p);
    m_apTables[m_cTables] = p;
    m_aPa[m_cTables]      = rPa;
    ++m_cTables;
    return p;
}

u64* NptSlat::Virt_For_Phys(Paddr pa) const {
    for (u32 i = 0; i < m_cTables; ++i) {
        if (m_aPa[i] == pa)
            return m_apTables[i];
    }
    return nullptr;
}

Status NptSlat::Build_Identity_Map() {
    ANIMUS_TRACE_FN();
    Release();

    const u64 u64Pages   = wdkcompat::Physical_Page_Count();
    // Size from the top of physical memory, not the page count (see the
    // matching note in ept.cpp): >4GB RAM remapped above the MMIO hole lives
    // beyond page_count*PAGE_SIZE and would otherwise be left unmapped.
    const u64 u64Top     = wdkcompat::Highest_Physical_Address();
    u64 u64MaxAddr       = (u64Top + (1ull << 30) - 1) & ~((1ull << 30) - 1);
    if (u64MaxAddr > (512ull << 30)) u64MaxAddr = 512ull << 30;
    if (u64MaxAddr < (4ull << 30))   u64MaxAddr = 4ull << 30;
    const u32 u32GbCount = static_cast<u32>(u64MaxAddr >> 30);
    m_u32GbCount = u32GbCount;

    ANIMUS_INFO("NPT: mapping %u GB (%llu physical pages)", u32GbCount, u64Pages);

    Paddr paPml4 = 0;
    u64*  pPml4  = Alloc_Page(paPml4);
    if (!pPml4) return Status::OUT_OF_MEMORY;

    Paddr paPdpt = 0;
    u64*  pPdpt  = Alloc_Page(paPdpt);
    if (!pPdpt) return Status::OUT_OF_MEMORY;

    pPml4[0] = (paPdpt & 0x000FFFFF'FFFFF000ull) | NPT_P | NPT_RW | NPT_US;

    for (u32 iGb = 0; iGb < u32GbCount; ++iGb) {
        Paddr paPd = 0;
        u64*  pPd  = Alloc_Page(paPd);
        if (!pPd) return Status::OUT_OF_MEMORY;

        pPdpt[iGb] = (paPd & 0x000FFFFF'FFFFF000ull) | NPT_P | NPT_RW | NPT_US;

        for (u32 j = 0; j < 512; ++j) {
            const Paddr pa2mb = (static_cast<u64>(iGb) << 30) |
                                (static_cast<u64>(j)   << 21);
            pPd[j] = (pa2mb & 0x000FFFFF'FFE00000ull) | NPT_P | NPT_RW | NPT_US | NPT_LARGE;
        }
    }

    m_paRoot = paPml4;
    ANIMUS_INFO("NPT: done (N_CR3=0x%llx, %u tables)", m_paRoot, m_cTables);
    return Status::OK;
}

Status NptSlat::Map_Page(Paddr paGpa, Paddr paHpa) {
    if ((paGpa & 0xFFF) || (paHpa & 0xFFF))
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    u64* pPd = m_apTables[2 + u32GbIdx];

    if (pPd[u32PdIdx] & NPT_LARGE) {
        Paddr paPt = 0;
        u64*  pPt  = Alloc_Page(paPt);
        if (!pPt) return Status::OUT_OF_MEMORY;

        const Paddr pa2mb = pPd[u32PdIdx] & 0x000FFFFF'FFE00000ull;
        for (u32 i = 0; i < 512; ++i)
            pPt[i] = (pa2mb + (static_cast<u64>(i) << 12)) | NPT_P | NPT_RW | NPT_US;

        pPd[u32PdIdx] = (paPt & 0x000FFFFF'FFFFF000ull) | NPT_P | NPT_RW | NPT_US;
    }

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    pPt[u32PtIdx] = (paHpa & 0x000FFFFF'FFFFF000ull) | NPT_P | NPT_RW | NPT_US;
    return Status::OK;
}

static constexpr u64 NPT_NX = 1ull << 63;

Status NptSlat::Map_Page_Perm(Paddr paGpa, Paddr paHpa, u8 u8Perms) {
    if ((paGpa & 0xFFF) || (paHpa & 0xFFF))
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    u64* pPd = m_apTables[2 + u32GbIdx];

    if (pPd[u32PdIdx] & NPT_LARGE) {
        Paddr paPt = 0;
        u64*  pPt  = Alloc_Page(paPt);
        if (!pPt) return Status::OUT_OF_MEMORY;

        const Paddr pa2mb = pPd[u32PdIdx] & 0x000FFFFF'FFE00000ull;
        for (u32 i = 0; i < 512; ++i)
            pPt[i] = (pa2mb + (static_cast<u64>(i) << 12)) | NPT_P | NPT_RW | NPT_US;

        pPd[u32PdIdx] = (paPt & 0x000FFFFF'FFFFF000ull) | NPT_P | NPT_RW | NPT_US;
    }

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    u64 u64Flags = NPT_US;
    if (u8Perms & (SLAT_PERM_READ | SLAT_PERM_WRITE | SLAT_PERM_EXECUTE))
        u64Flags |= NPT_P;
    if (u8Perms & SLAT_PERM_WRITE)
        u64Flags |= NPT_RW;
    if (!(u8Perms & SLAT_PERM_EXECUTE))
        u64Flags |= NPT_NX;

    pPt[u32PtIdx] = (paHpa & 0x000FFFFF'FFFFF000ull) | u64Flags;
    return Status::OK;
}

Status NptSlat::Set_Permissions(Paddr paGpa, u8 u8Perms) {
    if (paGpa & 0xFFF)
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    u64* pPd = m_apTables[2 + u32GbIdx];
    if (pPd[u32PdIdx] & NPT_LARGE)
        return Status::FAILED;

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    u64 u64Entry = pPt[u32PtIdx] & 0x000FFFFF'FFFFF000ull;
    u64Entry |= NPT_US;
    if (u8Perms & (SLAT_PERM_READ | SLAT_PERM_WRITE | SLAT_PERM_EXECUTE))
        u64Entry |= NPT_P;
    if (u8Perms & SLAT_PERM_WRITE)
        u64Entry |= NPT_RW;
    if (!(u8Perms & SLAT_PERM_EXECUTE))
        u64Entry |= NPT_NX;

    pPt[u32PtIdx] = u64Entry;
    return Status::OK;
}

u8 NptSlat::Get_Permissions(Paddr paGpa) const {
    if (paGpa & 0xFFF) return 0;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount) return 0;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    const u64* pPd = m_apTables[2 + u32GbIdx];
    if (pPd[u32PdIdx] & NPT_LARGE) return 0;

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    const u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return 0;

    const u64 e = pPt[u32PtIdx];
    u8 u8P = 0;
    if (e & NPT_P)                u8P |= SLAT_PERM_READ;
    if (e & NPT_RW)               u8P |= SLAT_PERM_WRITE;
    if (!(e & NPT_NX))            u8P |= SLAT_PERM_EXECUTE;
    return u8P;
}

Paddr NptSlat::Root_Pointer() const { return m_paRoot; }

// NPT TLB invalidation is per-VMCB: the architectural control is
// VMCB.TLB_CONTROL, which VMRUN consumes. There is no instruction that can be
// executed from an arbitrary context (and certainly not from the guest-
// context IOCTL path) to flush it, so record a deferred request here. Each
// LP's SVM exit handler observes the generation bump and sets TLB_CONTROL=1
// on its own VMCB, which also invalidates cached NPT walks.
void NptSlat::Invalidate() {
    Request_Invalidate();
}

} // namespace animus::amd
