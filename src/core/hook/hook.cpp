// SPDX-License-Identifier: MIT
#include "hook.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/memory/contiguous.hpp"
#include "../../platform/memory/pool.hpp"
#include "../../platform/memory/memory_mapper.hpp"
#include "../../platform/smp/smp.hpp"
#include "../hypercall/hypercall.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::hook {

namespace {
// Callback for smp::Broadcast_Dpc - runs on every LP, at DISPATCH_LEVEL, as
// part of the Remove_Hook synchronous-flush fix below.
Status Dpc_Flush_Slat(u32 /*u32LpIndex*/, void* /*pArg*/) {
    const u64 u64Result = hcall::Flush_Slat_On_This_Lp();
    return (u64Result == hcall::HCR_OK) ? Status::OK : Status::FAILED;
}
} // namespace

// -----------------------------------------------------------------------
// Private helpers
// -----------------------------------------------------------------------

HookEntry* HookManager::Find_Hook(Paddr paPage) {
    const Paddr paAligned = paPage & ~0xFFFull;
    for (u32 i = 0; i < m_u32Count; ++i) {
        if (m_aHooks[i].bActive && m_aHooks[i].paPage == paAligned)
            return &m_aHooks[i];
    }
    return nullptr;
}

const HookEntry* HookManager::Find_Hook(Paddr paPage) const {
    const Paddr paAligned = paPage & ~0xFFFull;
    for (u32 i = 0; i < m_u32Count; ++i) {
        if (m_aHooks[i].bActive && m_aHooks[i].paPage == paAligned)
            return &m_aHooks[i];
    }
    return nullptr;
}

u32 HookManager::Find_Hook_Index(Paddr paPage) const {
    const Paddr paAligned = paPage & ~0xFFFull;
    for (u32 i = 0; i < m_u32Count; ++i) {
        if (m_aHooks[i].bActive && m_aHooks[i].paPage == paAligned)
            return i;
    }
    return ~0u;
}

// Remove_Hook tombstones a removed entry (bActive = false) rather than
// compacting the array (see Remove_Hook for why
// compaction is unsafe here). This finds a tombstoned slot to reuse
// before growing m_u32Count, so repeated add/remove cycles don't exhaust
// MAX_HOOKS. Caller must hold m_oLock.
//
// A slot with a pending MTF restore is still bActive (it is installed, just
// temporarily read-through), so it is never handed out here; the only way a
// slot becomes free is Remove_Hook, which restores RWX and clears bNeedsMtf
// before tombstoning. If that removal races an LP still inside its MTF
// window, the bumped u32Generation makes the stale restore a no-op.
u32 HookManager::Find_Free_Slot_Index() const {
    for (u32 i = 0; i < m_u32Count; ++i) {
        if (!m_aHooks[i].bActive)
            return i;
    }
    return ~0u;
}

// -----------------------------------------------------------------------
// Public API
// -----------------------------------------------------------------------

Status HookManager::Init(ISlat* pSlat) {
    if (!pSlat) return Status::FAILED;
    // Re-probe after sleep/resume reaches here with the previous session's
    // table still populated; zeroing m_u32Count alone leaked its shadow pages.
    Destroy();
    m_pSlat = pSlat;
    KeInitializeSpinLock(&m_oLock);
    return Status::OK;
}

void HookManager::Destroy() {
    for (u32 i = 0; i < m_u32Count; ++i) {
        HookEntry& rEntry = m_aHooks[i];
        if (rEntry.bActive && rEntry.bShadowed) {
            mem::Contiguous_Free(rEntry.pOriginalVa);
            mem::Contiguous_Free(rEntry.pHookedVa);
        }
        rEntry = {};
    }
    m_u32Count    = 0;
    m_pfnHandler  = nullptr;
    m_pHandlerCtx = nullptr;
}

Status HookManager::Set_Page_Permissions(Paddr paPage, PagePerm ePerms) {
    if (!m_pSlat) return Status::FAILED;
    const Paddr paAligned = paPage & ~0xFFFull;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    // Resolve or allocate the bookkeeping slot BEFORE touching the SLAT.
    // The previous order applied the mapping and then checked capacity, so a
    // full table left a real permission change with no entry tracking it
    // (4) - unremovable and invisible to Query_Permissions.
    HookEntry* pEntry = Find_Hook(paAligned);
    bool bNewEntry = false;
    bool bGrewTable = false;
    if (!pEntry) {
        const u32 iFree = Find_Free_Slot_Index();
        if (iFree != ~0u) {
            pEntry = &m_aHooks[iFree];
        } else if (m_u32Count < MAX_HOOKS) {
            pEntry = &m_aHooks[m_u32Count++];
            bGrewTable = true;
        } else {
            KeReleaseSpinLock(&m_oLock, oldIrql);
            return Status::OUT_OF_MEMORY;
        }
        bNewEntry = true;
    }

    const Status e = m_pSlat->Map_Page_Perm(paAligned, paAligned,
                                            static_cast<u8>(ePerms));
    if (e != Status::OK) {
        // Undo the table growth so the slot is not leaked as a live-looking
        // entry whose mapping was never applied.
        if (bGrewTable) --m_u32Count;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return e;
    }

    if (bNewEntry) {
        pEntry->paPage = paAligned;
        pEntry->eOriginalPerms = PERM_RWX;
        pEntry->paOriginalPage = 0;
        pEntry->paHookedPage = 0;
        pEntry->pOriginalVa = nullptr;
        pEntry->pHookedVa = nullptr;
        pEntry->bActive = true;
        pEntry->bShadowed = false;
        pEntry->bNeedsMtf = false;
        pEntry->bRestoreFailed = false;
        pEntry->pfnPageHandler = nullptr;
        pEntry->pPageHandlerCtx = nullptr;
        pEntry->u32Generation++;   // invalidate any stale pending MTF
    }
    pEntry->eCurrentPerms = ePerms;

    KeReleaseSpinLock(&m_oLock, oldIrql);

    // Reachable from the IOCTL path, which runs in guest (non-root) context
    // where INVEPT/INVVPID is illegal. Every LP flushes on its next exit.
    m_pSlat->Request_Invalidate();
    return Status::OK;
}

Status HookManager::Set_Page_Handler(Paddr paPage, HookHandlerFn pfnHandler,
                                     void* pCtx) {
    if (!m_pSlat) return Status::FAILED;
    const Paddr paAligned = paPage & ~0xFFFull;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    HookEntry* pEntry = Find_Hook(paAligned);
    if (!pEntry) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return Status::FAILED;
    }
    pEntry->pfnPageHandler  = pfnHandler;
    pEntry->pPageHandlerCtx = pCtx;

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return Status::OK;
}

void HookManager::Clear_Page_Handler(Paddr paPage) {
    const Paddr paAligned = paPage & ~0xFFFull;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    HookEntry* pEntry = Find_Hook(paAligned);
    if (pEntry) {
        pEntry->pfnPageHandler  = nullptr;
        pEntry->pPageHandlerCtx = nullptr;
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
}

Status HookManager::Add_Shadow_Hook(Paddr paTarget, const void* pHookContent,
                                     HookHandlerFn pfnHandler, void* pCtx) {
    if (!m_pSlat || !pHookContent) return Status::FAILED;

    const Paddr paAligned = paTarget & ~0xFFFull;

    // Allocate shadow pages outside the lock (physically contiguous for SLAT).
    void* pOrigVa = mem::Contiguous_Alloc(PAGE_SIZE);
    void* pHookVa = mem::Contiguous_Alloc(PAGE_SIZE);
    if (!pOrigVa || !pHookVa) {
        mem::Contiguous_Free(pOrigVa);
        mem::Contiguous_Free(pHookVa);
        return Status::OUT_OF_MEMORY;
    }

    // A failed read means we don't actually know the page's real content -
    // installing a zero-filled "original" would make the shadow's R/W-fault
    // path hand the guest a page of zeroes instead of its real code/data on
    // every read, corrupting guest state (7). Abort
    // instead: there's no original to shadow if we can't read it.
    if (!mem::Read_Physical_Page(paAligned, pOrigVa)) {
        ANIMUS_WARN("hook: could not map GPA 0x%llx for shadow copy", paAligned);
        mem::Contiguous_Free(pOrigVa);
        mem::Contiguous_Free(pHookVa);
        return Status::FAILED;
    }
    RtlCopyMemory(pHookVa, pOrigVa, PAGE_SIZE);
    RtlCopyMemory(pHookVa, pHookContent, PAGE_SIZE);

    const Paddr paOrig = mem::Virt_To_Phys(pOrigVa);
    const Paddr paHook = mem::Virt_To_Phys(pHookVa);

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    if (Find_Hook(paAligned)) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        mem::Contiguous_Free(pOrigVa);
        mem::Contiguous_Free(pHookVa);
        return Status::ALREADY_RUNNING;
    }

    // Reuse a tombstoned slot from a prior Remove_Hook before growing
    // m_u32Count (see Remove_Hook).
    const u32 iFree = Find_Free_Slot_Index();
    if (iFree == ~0u && m_u32Count >= MAX_HOOKS) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        mem::Contiguous_Free(pOrigVa);
        mem::Contiguous_Free(pHookVa);
        return Status::OUT_OF_MEMORY;
    }

    // Intel: execute-only steady state on the hooked page. AMD can't
    // express execute-only (ISlat::Has_Execute_Only), so it's inverted -
    // clean page steady state, hooked page swapped in only for one
    // single-stepped execute fault (Handle_Violation/Handle_Mtf_Restore).
    const bool bAmdFallback = !m_pSlat->Has_Execute_Only();
    const Paddr paSteadyTarget  = bAmdFallback ? paOrig : paHook;
    const u8    u8SteadyPerms   = bAmdFallback ? SLAT_PERM_RW : SLAT_PERM_EXECUTE;

    Status e = m_pSlat->Map_Page_Perm(paAligned, paSteadyTarget, u8SteadyPerms);
    if (e != Status::OK) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        mem::Contiguous_Free(pOrigVa);
        mem::Contiguous_Free(pHookVa);
        return e;
    }

    HookEntry& rEntry = (iFree != ~0u) ? m_aHooks[iFree] : m_aHooks[m_u32Count++];
    rEntry.paPage          = paAligned;
    rEntry.eOriginalPerms  = PERM_RWX;
    rEntry.eCurrentPerms   = bAmdFallback ? PERM_RW : PERM_EXECUTE;
    rEntry.paOriginalPage  = paOrig;
    rEntry.paHookedPage    = paHook;
    rEntry.pOriginalVa     = pOrigVa;
    rEntry.pHookedVa       = pHookVa;
    rEntry.bActive         = true;
    rEntry.bShadowed       = true;
    rEntry.bAmdNxFallback  = bAmdFallback;
    rEntry.bNeedsMtf       = false;
    rEntry.bRestoreFailed  = false;
    rEntry.pfnPageHandler  = nullptr;
    rEntry.pPageHandlerCtx = nullptr;
    rEntry.u32Generation++;   // invalidate any stale pending MTF

    if (pfnHandler)
        Set_Handler(pfnHandler, pCtx);

    KeReleaseSpinLock(&m_oLock, oldIrql);

    // The target page's translation changed. Add_Shadow_Hook is reached from
    // the IOCTL path (guest context), where INVEPT is illegal, so request a
    // deferred flush on every LP instead.
    m_pSlat->Request_Invalidate();

    ANIMUS_INFO("hook: shadow hook at GPA 0x%llx (orig=0x%llx hook=0x%llx)",
             paAligned, paOrig, paHook);
    return Status::OK;
}

Status HookManager::Remove_Hook(Paddr paTarget) {
    if (!m_pSlat) return Status::FAILED;
    const Paddr paAligned = paTarget & ~0xFFFull;

    void* pFreeOrig = nullptr;
    void* pFreeHook = nullptr;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    const u32 iIdx = Find_Hook_Index(paAligned);
    if (iIdx == ~0u) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return Status::FAILED;
    }

    HookEntry& rEntry = m_aHooks[iIdx];

    // A removal whose SLAT restore fails must not be treated as a removal.
    // The previous behaviour logged the failure, tombstoned the entry anyway
    // and freed the shadow pages: the page stayed execute-only with no entry
    // left to service the violation, so the very next access fell through to
    // the backend's "unhandled EPT/NPT violation" path, which tears the
    // hypervisor down. Keep the hook fully installed and report the failure
    // to the caller instead.
    const Status eRestoreStatus = m_pSlat->Map_Page_Perm(paAligned, paAligned, SLAT_PERM_RWX);
    if (eRestoreStatus != Status::OK) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        ANIMUS_ERR("hook: failed to restore RWX at GPA 0x%llx (status=%s); "
                   "hook left installed",
                   paAligned, Status_Name(eRestoreStatus));
        return eRestoreStatus;
    }

    if (rEntry.bShadowed) {
        pFreeOrig = rEntry.pOriginalVa;
        pFreeHook = rEntry.pHookedVa;
    }

    // Tombstone rather than compact (5): the old
    // "swap with the last live entry" compaction relocated whatever hook
    // was at m_aHooks[m_u32Count-1] into this slot. Any VCPU with a
    // pending MTF restore (Vcpu::u32MtfPending) referencing either index
    // - this one, or the one that just got moved - would then either
    // silently drop its restore (index now out of range) or, worse,
    // apply the restore to the WRONG hook's now-relocated data. Leaving
    // this slot inactive keeps every other live hook's index stable;
    // Set_Page_Permissions/Add_Shadow_Hook scan for and reuse tombstoned
    // slots before growing m_u32Count, so this doesn't leak capacity.
    // Reuse bumps u32Generation so an in-flight MTF restore armed against
    // the old occupant is dropped rather than applied to the new hook.
    rEntry.bActive   = false;
    rEntry.bNeedsMtf = false;

    KeReleaseSpinLock(&m_oLock, oldIrql);

    // Guest-context caller: never INVEPT here (see Set_Page_Permissions).
    m_pSlat->Request_Invalidate();

    // v8 audit, "Problem B": a generation bump is a request, not an
    // acknowledgement. Freeing the shadow pages right after it left a
    // window where another LP, still running with a cached EPT/NPT
    // translation into pFreeOrig/pFreeHook, could read/write/fetch through
    // to freed memory before its own exit handler got around to flushing on
    // some later, unrelated exit - or never, if that LP's guest stays busy
    // and doesn't take one. Broadcast_Dpc runs Dpc_Flush_Slat on every LP
    // and blocks until all have returned; each one traps into that exact
    // LP's own root-mode exit handler via a keyed VMCALL/VMMCALL and back
    // (VMCALL/VMMCALL always cause a VM exit - there's no control that
    // disables it), so by the time this returns every LP has actually
    // flushed, not just been asked to. Safe to block here: Remove_Hook is
    // only reachable from the IOCTL path, which runs at PASSIVE_LEVEL - the
    // in-guest VMCALL unhook path (HC_UNHOOK_PAGE) is disabled precisely
    // because it can't satisfy that (see hypercall.hpp).
    //
    // aResults used to be nullptr: Broadcast_Dpc still blocked for every LP,
    // but a LP whose flush came back Status::FAILED was indistinguishable
    // from one that actually flushed, so the free happened anyway. Real
    // per-LP array, checked before anything gets freed.
    const u32 u32Lps = smp::Get_Lp_Count();
    Status* aFlushResults = static_cast<Status*>(
        mem::Pool_Alloc(sizeof(Status) * u32Lps));

    smp::Broadcast_Dpc(Dpc_Flush_Slat, nullptr, aFlushResults);

    bool bAllFlushed = (aFlushResults != nullptr);
    if (aFlushResults) {
        for (u32 i = 0; i < u32Lps; ++i) {
            if (aFlushResults[i] != Status::OK) {
                bAllFlushed = false;
                ANIMUS_ERR("hook: LP %u failed to flush SLAT translation "
                           "for GPA 0x%llx", i, paAligned);
            }
        }
        mem::Pool_Free(aFlushResults);
    } else {
        ANIMUS_ERR("hook: could not allocate flush-result array for GPA "
                   "0x%llx; treating every LP as unconfirmed", paAligned);
    }

    if (!bAllFlushed) {
        // At least one LP unconfirmed - freeing now risks a use-after-free
        // on a stale cached translation. Leak instead; the entry's already
        // tombstoned and back to RWX, so this is just the two shadow pages.
        ANIMUS_ERR("hook: leaking shadow pages for GPA 0x%llx - SLAT flush "
                   "not confirmed on every LP", paAligned);
        return Status::FAILED;
    }

    mem::Contiguous_Free(pFreeOrig);
    mem::Contiguous_Free(pFreeHook);

    ANIMUS_INFO("hook: removed hook at GPA 0x%llx", paAligned);
    return Status::OK;
}

bool HookManager::Handle_Violation(const ViolationInfo& rInfo, Vcpu& rVcpu) {
    const Paddr paAligned = rInfo.paFault & ~0xFFFull;

    // See platform/irql_guard.hpp. Report "not ours" - the backend's
    // unhandled-violation path devirtualizes cleanly instead.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("hook: skipping violation handling at GPA 0x%llx - "
                   "host IRQL above DISPATCH_LEVEL", paAligned);
        return false;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    const u32 iIdx = Find_Hook_Index(paAligned);
    if (iIdx == ~0u) {
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return false;
    }

    HookEntry& rEntry = m_aHooks[iIdx];

    // v8 audit: a page whose MTF restore previously failed (see
    // Handle_Mtf_Restore) has permissions that may no longer match
    // eCurrentPerms/bShadowed's bookkeeping - hardware state and software
    // state have diverged in an unknown direction. Evaluating the normal
    // allow/deny policy against that bookkeeping would be a guess; deny
    // every further access unconditionally instead (fail closed) until the
    // hook is removed and, if wanted, re-added fresh.
    if (rEntry.bRestoreFailed) {
        rVcpu.bPendingGpInject = true;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return true;
    }

    if (rEntry.bShadowed && rEntry.bAmdNxFallback) {
        // Inverted AMD scheme (see Add_Shadow_Hook). Execute fault = the
        // hook trigger, swap to the hooked page for one single-stepped
        // instruction. R/W fault here means one landed mid-window; swap
        // straight back to clean without arming a fresh single-step.
        const bool    bTrigger   = rInfo.bExecute;
        const Paddr   paTarget   = bTrigger ? rEntry.paHookedPage : rEntry.paOriginalPage;
        const u8      u8Perms    = bTrigger ? SLAT_PERM_RX : SLAT_PERM_RW;
        const Status  eMap       = m_pSlat->Map_Page_Perm(paAligned, paTarget, u8Perms);
        if (eMap != Status::OK) {
            rVcpu.bPendingGpInject = true;
            KeReleaseSpinLock(&m_oLock, oldIrql);
            ANIMUS_ERR("hook: AMD NX-fallback map failed at GPA 0x%llx (status=%s)",
                       paAligned, Status_Name(eMap));
            return true;
        }
        // Local flush plus generation bump - see the shadow R/W branch below.
        m_pSlat->Request_Invalidate();
        m_pSlat->Invalidate();
        if (bTrigger) {
            rEntry.bNeedsMtf = true;
            rVcpu.u32MtfPending = iIdx;
            rVcpu.u32MtfPendingGen = rEntry.u32Generation;
            ANIMUS_DEBUG("hook: AMD NX-fallback execute fault at GPA 0x%llx RIP=0x%llx",
                      paAligned, rInfo.u64Rip);
        } else {
            ANIMUS_DEBUG("hook: AMD NX-fallback R/W fault at GPA 0x%llx (mid-window)",
                      paAligned);
        }
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return true;
    }

    if (rEntry.bShadowed) {
        if (rInfo.bRead || rInfo.bWrite) {
            // Root mode: a direct flush is legal here and necessary, or the
            // retried access can hit the same stale translation.
            const Status eMap = m_pSlat->Map_Page_Perm(paAligned, rEntry.paOriginalPage,
                                                       SLAT_PERM_RW);
            if (eMap != Status::OK) {
                // Can't hand the guest its real page. Resolve the fault like
                // a denied access instead of returning into the same fault.
                rVcpu.bPendingGpInject = true;
                KeReleaseSpinLock(&m_oLock, oldIrql);
                ANIMUS_ERR("hook: shadow R/W map failed at GPA 0x%llx (status=%s)",
                           paAligned, Status_Name(eMap));
                return true;
            }
            // Invalidate() below only flushes the executing processor, which
            // is not enough: these are shared SLAT tables, so another LP may
            // still have the old permissions cached for this GPA and write
            // straight through the hook. Bump the generation too; every LP
            // then flushes its own translations on its next exit.
            m_pSlat->Request_Invalidate();
            m_pSlat->Invalidate();
            rEntry.bNeedsMtf = true;
            rVcpu.u32MtfPending = iIdx;
            rVcpu.u32MtfPendingGen = rEntry.u32Generation;
            KeReleaseSpinLock(&m_oLock, oldIrql);
            ANIMUS_DEBUG("hook: shadow R/W fault at GPA 0x%llx RIP=0x%llx",
                      paAligned, rInfo.u64Rip);
            return true;
        }
        if (rInfo.bExecute) {
            const Status eMap = m_pSlat->Map_Page_Perm(paAligned, rEntry.paHookedPage,
                                                       SLAT_PERM_EXECUTE);
            if (eMap != Status::OK) {
                rVcpu.bPendingGpInject = true;
                KeReleaseSpinLock(&m_oLock, oldIrql);
                ANIMUS_ERR("hook: shadow X map failed at GPA 0x%llx (status=%s)",
                           paAligned, Status_Name(eMap));
                return true;
            }
            // Local flush plus generation bump - see the shadow R/W branch.
            m_pSlat->Request_Invalidate();
            m_pSlat->Invalidate();
            KeReleaseSpinLock(&m_oLock, oldIrql);
            ANIMUS_DEBUG("hook: shadow X fault at GPA 0x%llx", paAligned);
            return true;
        }
    }

    if (rInfo.bWrite && (rEntry.eCurrentPerms & PERM_EXECUTE) &&
        !(rEntry.eCurrentPerms & PERM_WRITE)) {
        ViolationAction eAction = ACTION_DENY;
        HookHandlerFn pfnHandler = rEntry.pfnPageHandler
                                       ? rEntry.pfnPageHandler
                                       : m_pfnHandler;
        void* pHandlerCtx = rEntry.pfnPageHandler
                                ? rEntry.pPageHandlerCtx
                                : m_pHandlerCtx;
        if (pfnHandler)
            eAction = pfnHandler(rInfo, pHandlerCtx);

        // ACTION_ALLOW and ACTION_LOG_ONLY both let the write actually
        // happen (that's what "log, don't block" means) - identical
        // resolution, differing only in whether this logs. ACTION_DENY
        // must NOT just return true with nothing changed: permissions
        // stay execute-only and the guest resumes at the identical
        // faulting instruction, re-faulting forever. a real denial means
        // the write never happens and the
        // guest sees it the way hardware would: #GP. Injecting that is
        // vendor-specific (VMCS vs. VMCB), so this just raises the
        // request on the owning VCPU for the caller to act on.
        if (eAction == ACTION_ALLOW || eAction == ACTION_LOG_ONLY) {
            const Status eMap = m_pSlat->Set_Permissions(paAligned, SLAT_PERM_RWX);
            if (eMap != Status::OK) {
                // Letting the write through was the whole point of this
                // branch; if the permission change did not take, the guest
                // would only re-fault. Resolve it as a denial instead.
                rVcpu.bPendingGpInject = true;
                KeReleaseSpinLock(&m_oLock, oldIrql);
                ANIMUS_ERR("hook: W^X allow failed at GPA 0x%llx (status=%s)",
                           paAligned, Status_Name(eMap));
                return true;
            }
            // Local flush plus generation bump - see the shadow R/W branch.
            // Giving one LP a temporary RW window on an execute-only page is
            // only safe if every other LP stops using its cached R+X entry.
            m_pSlat->Request_Invalidate();
            m_pSlat->Invalidate();
            rEntry.bNeedsMtf = true;
            rVcpu.u32MtfPending = iIdx;
            rVcpu.u32MtfPendingGen = rEntry.u32Generation;
            KeReleaseSpinLock(&m_oLock, oldIrql);
            if (eAction == ACTION_LOG_ONLY) {
                ANIMUS_WARN("W^X violation (logged, allowed): GPA 0x%llx RIP=0x%llx",
                         paAligned, rInfo.u64Rip);
            }
            return true;
        }

        rVcpu.bPendingGpInject = true;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        ANIMUS_WARN("W^X violation (denied, #GP injected): GPA 0x%llx RIP=0x%llx",
                 paAligned, rInfo.u64Rip);
        return true;
    }

    if (rInfo.bExecute && (rEntry.eCurrentPerms & PERM_WRITE) &&
        !(rEntry.eCurrentPerms & PERM_EXECUTE)) {
        // Execute on a writable page. Previously this only logged and
        // returned "handled" with nothing changed - the guest resumed at the
        // same instruction and re-faulted forever (3). Deny
        // it the same way ACTION_DENY denies a write: the backend injects
        // #GP on this VCPU's next VM-entry.
        rVcpu.bPendingGpInject = true;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        ANIMUS_WARN("W^X violation (execute on writable, #GP injected): "
                    "GPA 0x%llx RIP=0x%llx", paAligned, rInfo.u64Rip);
        return true;
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return false;
}

bool HookManager::Handle_Mtf_Restore(Vcpu& rVcpu) {
    // See platform/irql_guard.hpp. Skip leaves u32MtfPending armed - a
    // later #DB at a safe IRQL completes the restore then.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("hook: skipping MTF restore - host IRQL above DISPATCH_LEVEL");
        return false;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    if (rVcpu.u32MtfPending >= m_u32Count) {
        rVcpu.u32MtfPending = ~0u;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return false;
    }

    HookEntry& rEntry = m_aHooks[rVcpu.u32MtfPending];
    // The slot may have been tombstoned and reused by a different hook while
    // this LP was in its single-step window. Applying the stale restore to
    // the new occupant would corrupt that hook's permissions.
    if (!rEntry.bNeedsMtf || rEntry.u32Generation != rVcpu.u32MtfPendingGen) {
        rVcpu.u32MtfPending = ~0u;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return false;
    }

    Status eRestore;
    if (rEntry.bShadowed && rEntry.bAmdNxFallback) {
        // Inverted AMD scheme: restore to clean, non-executable.
        eRestore = m_pSlat->Map_Page_Perm(rEntry.paPage, rEntry.paOriginalPage,
                                          SLAT_PERM_RW);
    } else if (rEntry.bShadowed) {
        eRestore = m_pSlat->Map_Page_Perm(rEntry.paPage, rEntry.paHookedPage,
                                          SLAT_PERM_EXECUTE);
    } else {
        eRestore = m_pSlat->Set_Permissions(rEntry.paPage,
                                            static_cast<u8>(rEntry.eCurrentPerms));
    }
    if (eRestore != Status::OK) {
        // v8 audit, "failed MTF restoration still leaves a protection
        // hole": the old behaviour cleared tracking and moved on, treating
        // a failed restore exactly like a successful one - the page was
        // left with whatever relaxed permissions Handle_Violation granted,
        // with nothing left tracking that it needed fixing. Latch
        // bRestoreFailed instead: Handle_Violation denies every further
        // access to this page unconditionally once this is set, rather
        // than silently running with permissions that no longer match what
        // the hook believes it installed.
        rEntry.bRestoreFailed = true;
        ANIMUS_ERR("hook: MTF restore failed at GPA 0x%llx (status=%s); "
                   "page now fails closed",
                   rEntry.paPage, Status_Name(eRestore));
    }
    // Local flush plus generation bump - see the shadow R/W branch. The
    // restore is allowed to fail (we log and move on), but a successful one
    // still has to reach every LP that cached the temporarily-relaxed
    // permissions.
    m_pSlat->Request_Invalidate();
    m_pSlat->Invalidate();

    rEntry.bNeedsMtf = false;
    rVcpu.u32MtfPending = ~0u;

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return true;
}

Status HookManager::Enforce_Wx(Paddr paBase, u64 u64Size) {
    if (!m_pSlat) return Status::FAILED;

    const Paddr paStart = paBase & ~0xFFFull;
    const Paddr paEnd   = (paBase + u64Size + 0xFFF) & ~0xFFFull;

    ANIMUS_INFO("W^X: enforcing R+X on GPA range [0x%llx, 0x%llx)", paStart, paEnd);

    u32 u32Pages = 0;
    for (Paddr pa = paStart; pa < paEnd; pa += PAGE_SIZE) {
        Status e = Set_Page_Permissions(pa, PERM_RX);
        if (e != Status::OK) {
            // The pages already changed must still take effect, and the
            // caller must not think the range is uniformly protected. This
            // call is guest-context (IOCTL), so request a deferred flush
            // rather than executing INVEPT here.
            ANIMUS_ERR("W^X: failed at GPA 0x%llx after %u page(s) (status=%s)",
                       pa, u32Pages, Status_Name(e));
            m_pSlat->Request_Invalidate();
            return e;
        }
        ++u32Pages;
    }

    m_pSlat->Request_Invalidate();
    ANIMUS_INFO("W^X: %u pages marked read+execute", u32Pages);
    return Status::OK;
}

PagePerm HookManager::Query_Permissions(Paddr paPage) const {
    auto* pSelf = const_cast<HookManager*>(this);
    KIRQL oldIrql;
    KeAcquireSpinLock(&pSelf->m_oLock, &oldIrql);

    const HookEntry* pEntry = Find_Hook(paPage);
    PagePerm eResult = PERM_RWX;
    if (pEntry && pEntry->bActive) {
        eResult = pEntry->eCurrentPerms;
    } else if (m_pSlat) {
        // Fallback for untracked pages: the SLAT already knows their real
        // permissions (e.g. pages another module protected through a
        // different path). PagePerm and SLAT_PERM_* share the same bit
        // layout, so no translation is needed. A zero result means large
        // page or unmapped - keep the previous RWX answer in that case.
        const u8 u8Slat = m_pSlat->Get_Permissions(paPage & ~0xFFFull);
        if (u8Slat != 0)
            eResult = static_cast<PagePerm>(u8Slat);
    }

    KeReleaseSpinLock(&pSelf->m_oLock, oldIrql);
    return eResult;
}

void HookManager::Set_Handler(HookHandlerFn pfnHandler, void* pCtx) {
    m_pfnHandler = pfnHandler;
    m_pHandlerCtx = pCtx;
}

u32 HookManager::Hook_Count() const {
    auto* pSelf = const_cast<HookManager*>(this);
    KIRQL oldIrql;
    KeAcquireSpinLock(&pSelf->m_oLock, &oldIrql);

    u32 u32Active = 0;
    for (u32 i = 0; i < m_u32Count; ++i) {
        if (m_aHooks[i].bActive)
            ++u32Active;
    }

    KeReleaseSpinLock(&pSelf->m_oLock, oldIrql);
    return u32Active;
}

} // namespace animus::hook
