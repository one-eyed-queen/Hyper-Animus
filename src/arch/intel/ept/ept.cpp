// SPDX-License-Identifier: MIT
#include "ept.hpp"
#include "../../x86/mtrr.hpp"
#include "../../../platform/memory/contiguous.hpp"
#include "../../../platform/wdk_compat.hpp"

namespace animus::intel {

extern "C" void Asm_Invept(u64 u64Type, const void* pDesc);

EptSlat::~EptSlat() {
    Release();
}

void EptSlat::Release() {
    for (u32 i = 0; i < m_cTables; ++i)
        mem::Contiguous_Free(m_apTables[i]);
    m_cTables    = 0;
    m_u32GbCount = 0;
    m_paEptp     = 0;
}

u64* EptSlat::Alloc_Page(Paddr& rPa) {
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

u64* EptSlat::Virt_For_Phys(Paddr pa) const {
    for (u32 i = 0; i < m_cTables; ++i) {
        if (m_aPa[i] == pa)
            return m_apTables[i];
    }
    return nullptr;
}

Status EptSlat::Build_Identity_Map() {
    ANIMUS_TRACE_FN();
    Release();

    x86::MtrrState oMtrr;
    oMtrr.Init();

    const u64 u64Pages   = wdkcompat::Physical_Page_Count();
    // Size the identity map from the TOP of physical memory, not the page
    // count: on >4GB machines RAM is remapped above the 4GB MMIO hole, so the
    // highest RAM address exceeds page_count*PAGE_SIZE. Sizing from the count
    // leaves that high RAM unmapped -> guest EPT violation -> LP teardown.
    const u64 u64Top     = wdkcompat::Highest_Physical_Address();
    u64 u64MaxAddr       = (u64Top + (1ull << 30) - 1) & ~((1ull << 30) - 1);
    if (u64MaxAddr > (512ull << 30)) u64MaxAddr = 512ull << 30;
    if (u64MaxAddr < (4ull << 30))   u64MaxAddr = 4ull << 30;
    const u32 u32GbCount = static_cast<u32>(u64MaxAddr >> 30);
    m_u32GbCount = u32GbCount;

    ANIMUS_INFO("EPT: mapping %u GB (%llu physical pages)", u32GbCount, u64Pages);

    Paddr paPml4 = 0;
    u64*  pPml4  = Alloc_Page(paPml4);
    if (!pPml4) return Status::OUT_OF_MEMORY;

    Paddr paPdpt = 0;
    u64*  pPdpt  = Alloc_Page(paPdpt);
    if (!pPdpt) return Status::OUT_OF_MEMORY;

    pPml4[0] = (paPdpt & 0x000FFFFF'FFFFF000ull) | EPT_RWX;

    for (u32 iGb = 0; iGb < u32GbCount; ++iGb) {
        Paddr paPd = 0;
        u64*  pPd  = Alloc_Page(paPd);
        if (!pPd) return Status::OUT_OF_MEMORY;

        pPdpt[iGb] = (paPd & 0x000FFFFF'FFFFF000ull) | EPT_RWX;

        for (u32 j = 0; j < 512; ++j) {
            const Paddr pa2mb = (static_cast<u64>(iGb) << 30) |
                                (static_cast<u64>(j)   << 21);
            const u8 u8Mt = oMtrr.Query_Type(pa2mb);
            // EPT_XU alongside EPT_X: CPU_BASED2_MBEC may be requested
            // later purely because the CPU supports it (see
            // vmx_backend.cpp), independent of whether any caller ever
            // installs a HookKind::MBEC_* split. Once that control is
            // live, every EPT leaf's bit 10 is consulted for user-mode
            // fetches - an identity-map page with X=1,XU=0 would silently
            // deny every CPL3 execute system-wide. Setting both here keeps
            // "normal" pages behaving exactly like pre-MBEC EPT (execute
            // allowed at every CPL) until something explicitly narrows it.
            pPd[j] = (pa2mb & 0x000FFFFF'FFE00000ull) | EPT_RWX | EPT_XU | Ept_Mt(u8Mt) | EPT_LARGE;
        }
    }

    // EPTP: WB memory type for paging structures (6), 4-level walk (3 in bits [5:3])
    m_paEptp = (paPml4 & 0x000FFFFF'FFFFF000ull) | (3ull << 3) | 6ull;

    ANIMUS_INFO("EPT: done (EPTP=0x%llx, %u tables)", m_paEptp, m_cTables);
    return Status::OK;
}

Status EptSlat::Map_Page(Paddr paGpa, Paddr paHpa) {
    if ((paGpa & 0xFFF) || (paHpa & 0xFFF))
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    // PD pages start at index 2 in m_apTables (0=PML4, 1=PDPT)
    u64* pPd = m_apTables[2 + u32GbIdx];

    if (pPd[u32PdIdx] & EPT_LARGE) {
        const u64 u64Mt = pPd[u32PdIdx] & EPT_MT_MASK;

        Paddr paPt = 0;
        u64*  pPt  = Alloc_Page(paPt);
        if (!pPt) return Status::OUT_OF_MEMORY;

        const Paddr pa2mb = pPd[u32PdIdx] & 0x000FFFFF'FFE00000ull;
        for (u32 i = 0; i < 512; ++i)
            pPt[i] = (pa2mb + (static_cast<u64>(i) << 12)) | EPT_RWX | EPT_XU | u64Mt;

        pPd[u32PdIdx] = (paPt & 0x000FFFFF'FFFFF000ull) | EPT_RWX;
    }

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    pPt[u32PtIdx] = (paHpa & 0x000FFFFF'FFFFF000ull) | EPT_RWX | EPT_XU | (pPt[u32PtIdx] & EPT_MT_MASK);
    return Status::OK;
}

Status EptSlat::Map_Page_Perm(Paddr paGpa, Paddr paHpa, u8 u8Perms) {
    if ((paGpa & 0xFFF) || (paHpa & 0xFFF))
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    u64* pPd = m_apTables[2 + u32GbIdx];

    if (pPd[u32PdIdx] & EPT_LARGE) {
        const u64 u64Mt = pPd[u32PdIdx] & EPT_MT_MASK;

        Paddr paPt = 0;
        u64*  pPt  = Alloc_Page(paPt);
        if (!pPt) return Status::OUT_OF_MEMORY;

        const Paddr pa2mb = pPd[u32PdIdx] & 0x000FFFFF'FFE00000ull;
        for (u32 i = 0; i < 512; ++i)
            pPt[i] = (pa2mb + (static_cast<u64>(i) << 12)) | EPT_RWX | EPT_XU | u64Mt;

        pPd[u32PdIdx] = (paPt & 0x000FFFFF'FFFFF000ull) | EPT_RWX;
    }

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    u64 u64Flags = pPt[u32PtIdx] & EPT_MT_MASK;
    if (u8Perms & SLAT_PERM_READ)    u64Flags |= EPT_R;
    if (u8Perms & SLAT_PERM_WRITE)   u64Flags |= EPT_W;
    // Both exec bits together: SLAT_PERM_EXECUTE through this general
    // entry point means "executable", full stop - the same thing it meant
    // before EPT_XU existed. Only Map_Page_Perm_Split_Exec can set one
    // without the other.
    if (u8Perms & SLAT_PERM_EXECUTE) u64Flags |= EPT_X | EPT_XU;

    pPt[u32PtIdx] = (paHpa & 0x000FFFFF'FFFFF000ull) | u64Flags;
    return Status::OK;
}

Status EptSlat::Map_Page_Perm_Split_Exec(Paddr paGpa, Paddr paHpa, u8 u8BasePerms,
                                          bool bKernelExec, bool bUserExec) {
    if (!m_bMbecEnabled)
        return ISlat::Map_Page_Perm_Split_Exec(paGpa, paHpa, u8BasePerms, bKernelExec, bUserExec);

    if ((paGpa & 0xFFF) || (paHpa & 0xFFF))
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    u64* pPd = m_apTables[2 + u32GbIdx];

    if (pPd[u32PdIdx] & EPT_LARGE) {
        const u64 u64Mt = pPd[u32PdIdx] & EPT_MT_MASK;

        Paddr paPt = 0;
        u64*  pPt  = Alloc_Page(paPt);
        if (!pPt) return Status::OUT_OF_MEMORY;

        const Paddr pa2mb = pPd[u32PdIdx] & 0x000FFFFF'FFE00000ull;
        for (u32 i = 0; i < 512; ++i)
            pPt[i] = (pa2mb + (static_cast<u64>(i) << 12)) | EPT_RWX | EPT_XU | u64Mt;

        pPd[u32PdIdx] = (paPt & 0x000FFFFF'FFFFF000ull) | EPT_RWX;
    }

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    u64 u64Flags = pPt[u32PtIdx] & EPT_MT_MASK;
    if (u8BasePerms & SLAT_PERM_READ)  u64Flags |= EPT_R;
    if (u8BasePerms & SLAT_PERM_WRITE) u64Flags |= EPT_W;
    if (bKernelExec) u64Flags |= EPT_X;
    if (bUserExec)   u64Flags |= EPT_XU;

    pPt[u32PtIdx] = (paHpa & 0x000FFFFF'FFFFF000ull) | u64Flags;
    return Status::OK;
}

Status EptSlat::Set_Permissions(Paddr paGpa, u8 u8Perms) {
    if (paGpa & 0xFFF)
        return Status::FAILED;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount)
        return Status::NOT_SUPPORTED;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    u64* pPd = m_apTables[2 + u32GbIdx];
    if (pPd[u32PdIdx] & EPT_LARGE)
        return Status::FAILED;

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return Status::FAILED;

    // Clears EPT_XU along with EPT_X (preserves MT + PA): a page that had
    // an asymmetric MBEC split before this call (e.g. a HookKind::MBEC_*
    // entry or a prior Map_Page_Perm_Split_Exec) must not keep a stale XU
    // bit once a plain Set_Permissions() call is asking for this page's
    // general-purpose permissions - same reasoning as Map_Page_Perm below.
    u64 u64Entry = pPt[u32PtIdx] & ~(EPT_R | EPT_W | EPT_X | EPT_XU);
    if (u8Perms & SLAT_PERM_READ)    u64Entry |= EPT_R;
    if (u8Perms & SLAT_PERM_WRITE)   u64Entry |= EPT_W;
    if (u8Perms & SLAT_PERM_EXECUTE) u64Entry |= EPT_X | EPT_XU;

    pPt[u32PtIdx] = u64Entry;
    return Status::OK;
}

u8 EptSlat::Get_Permissions(Paddr paGpa) const {
    if (paGpa & 0xFFF) return 0;

    const u32 u32GbIdx = static_cast<u32>(paGpa >> 30);
    if (u32GbIdx >= m_u32GbCount) return 0;

    const u32 u32PdIdx = static_cast<u32>((paGpa >> 21) & 0x1FF);
    const u32 u32PtIdx = static_cast<u32>((paGpa >> 12) & 0x1FF);

    const u64* pPd = m_apTables[2 + u32GbIdx];
    if (pPd[u32PdIdx] & EPT_LARGE) return 0;

    const Paddr paPtPhys = pPd[u32PdIdx] & 0x000FFFFF'FFFFF000ull;
    const u64* pPt = Virt_For_Phys(paPtPhys);
    if (!pPt) return 0;

    const u64 e = pPt[u32PtIdx];
    u8 u8P = 0;
    if (e & EPT_R) u8P |= SLAT_PERM_READ;
    if (e & EPT_W) u8P |= SLAT_PERM_WRITE;
    // PagePerm/SLAT_PERM_* predate the CPL split and have no bit for "user
    // exec only" - reports the supervisor-visible (EPT_X) side, which is
    // what every caller except the MBEC hook path already assumes. A page
    // with X=0,XU=1 (HookKind::MBEC_USER_EXEC) reports as non-executable
    // here even though CPL3 can run it; query it through
    // HookManager::Query_Permissions's owner if the XU side matters.
    if (e & EPT_X) u8P |= SLAT_PERM_EXECUTE;
    return u8P;
}

Paddr EptSlat::Root_Pointer() const { return m_paEptp; }

void EptSlat::Invalidate() {
    // Type 1 (single-context) for this EPTP. It only flushes the executing
    // logical processor, which is exactly the contract ISlat::Invalidate()
    // has: callers in root mode flush their own LP, and Request_Invalidate()
    // makes every other LP do the same on its next exit.
    struct { u64 u64Eptp; u64 u64Rsvd; } oDesc = { m_paEptp, 0 };
    Asm_Invept(1, &oDesc);
}

} // namespace animus::intel
