// SPDX-License-Identifier: MIT
#include "idt_guard.hpp"
#include "../backend/virtualization.hpp"
#include "../process/process_track.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/cpu/cpu_asm.hpp"
#include "../../platform/cpu/control_regs.hpp"
#include "../../platform/memory/guest_va.hpp"
#include "../../platform/memory/memory_mapper.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::idt {

namespace {

u64 Read_U64_Counter(const u64& rValue) {
    return static_cast<u64>(InterlockedCompareExchange64(
        reinterpret_cast<volatile LONG64*>(const_cast<u64*>(&rValue)), 0, 0));
}

void Increment_U64(u64& rValue) {
    InterlockedIncrement64(reinterpret_cast<volatile LONG64*>(&rValue));
}

void Add_U64(u64& rValue, u64 u64Delta) {
    InterlockedExchangeAdd64(reinterpret_cast<volatile LONG64*>(&rValue),
                             static_cast<LONG64>(u64Delta));
}

// Number of 16-byte gates a limit describes, capped at the architectural
// maximum. A limit of 0xFFFF describes 4096 gates; we never snapshot more
// than 256 (four 4 KiB pages), which is the architectural IDT maximum.
u32 Gate_Count(u16 u16Limit) {
    u32 u32Count = (static_cast<u32>(u16Limit) + 1u) / ANIMUS_IDT_DESC_SIZE;
    if (u32Count > ANIMUS_IDT_MAX_VECTORS)
        u32Count = ANIMUS_IDT_MAX_VECTORS;
    return u32Count;
}

} // namespace

// -----------------------------------------------------------------------
// Singleton
// -----------------------------------------------------------------------

static IdtGuard g_oIdtGuard;

IdtGuard& Idt_Guard() { return g_oIdtGuard; }

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

bool IdtGuard::Read_Guest_Safe(u64 u64Cr3, u64 u64Va, void* pDst,
                               u32 u32Size) {
    if (!pDst || u32Size == 0)
        return false;

    u8* pOut = static_cast<u8*>(pDst);
    u32 u32Done = 0;
    while (u32Done < u32Size) {
        const mem::GvaTranslation t =
            mem::Translate_Gva(u64Cr3, u64Va + u32Done,
                               mem::Read_Physical_Safe);
        if (!t.bValid)
            return false;

        const u32 u32PageOff = static_cast<u32>(t.paPhys & 0xFFF);
        const u32 u32Avail   = PAGE_SIZE - u32PageOff;
        const u32 u32Chunk   = (u32Size - u32Done < u32Avail)
                                   ? (u32Size - u32Done)
                                   : u32Avail;
        if (!mem::Read_Physical_Safe(t.paPhys, pOut + u32Done, u32Chunk))
            return false;
        u32Done += u32Chunk;
    }
    return true;
}

void IdtGuard::Decode_Gate(const u8 (&rRaw)[ANIMUS_IDT_DESC_SIZE],
                           IdtEntry& rEntry) {
    RtlZeroMemory(&rEntry, sizeof(rEntry));

    u64 u64Low = 0;
    u64 u64High = 0;
    RtlCopyMemory(&u64Low, rRaw, sizeof(u64Low));
    RtlCopyMemory(&u64High, rRaw + 8, sizeof(u64High));
    rEntry.u64RawLow  = u64Low;
    rEntry.u64RawHigh = u64High;

    rEntry.u16Selector = static_cast<u16>(u64Low >> 16);

    const u8 u8Byte4 = static_cast<u8>(u64Low >> 32);
    const u8 u8Byte5 = static_cast<u8>(u64Low >> 40);
    rEntry.u8Ist     = static_cast<u8>(u8Byte4 & 0x07);
    rEntry.u8Type    = static_cast<u8>(u8Byte5 & 0x0F);
    rEntry.u8Dpl     = static_cast<u8>((u8Byte5 >> 5) & 0x03);
    rEntry.u8Present = static_cast<u8>((u8Byte5 >> 7) & 0x01);

    const u64 u64OffLow  = u64Low & 0xFFFFull;
    const u64 u64OffMid  = (u64Low >> 48) & 0xFFFFull;
    const u64 u64OffHigh = u64High & 0xFFFFFFFFull;
    rEntry.u64Offset = u64OffLow | (u64OffMid << 16) | (u64OffHigh << 32);
}

Status IdtGuard::Capture_From(IdtState& rOut, u64 u64Base, u16 u16Limit,
                              u64 u64Cr3, bool bSafe) {
    RtlZeroMemory(&rOut, sizeof(rOut));
    rOut.u64Base  = u64Base;
    rOut.u16Limit = u16Limit;

    const u32 u32Gates = Gate_Count(u16Limit);
    if (u32Gates == 0)
        return Status::FAILED;

    u32 u32Read = 0;
    for (u32 i = 0; i < u32Gates; ++i) {
        const u64 u64Va = u64Base + static_cast<u64>(i) * ANIMUS_IDT_DESC_SIZE;
        const bool bOk = bSafe
                             ? Read_Guest_Safe(u64Cr3, u64Va, rOut.aRaw[i],
                                               ANIMUS_IDT_DESC_SIZE)
                             : mem::Read_Guest_Virtual(u64Cr3, u64Va,
                                                       rOut.aRaw[i],
                                                       ANIMUS_IDT_DESC_SIZE);
        // A partial table is still useful (Verify only walks the captured
        // prefix); a hole means the rest is not trustworthy, so stop.
        if (!bOk)
            break;
        ++u32Read;
    }

    if (u32Read == 0)
        return Status::FAILED;

    rOut.u16Count = static_cast<u16>(u32Read);
    rOut.u32Valid = 1;
    return Status::OK;
}

Status IdtGuard::Capture_Live(IdtState& rOut) const {
    cpu::DescTableReg oIdtr = {};
    cpu::Asm_Sidt(&oIdtr);
    return Capture_From(rOut, oIdtr.u64Base, oIdtr.u16Limit,
                        cpu::Read_Cr3(), false);
}

// -----------------------------------------------------------------------
// Configure / page protection
// -----------------------------------------------------------------------

Status IdtGuard::Configure(const IdtGuardConfig& rCfg,
                           IVirtualization* pBackend,
                           hook::HookManager* pHooks) {
    if (rCfg.u32ProtectPages > ANIMUS_IDT_MAX_PAGES)
        return Status::FAILED;
    if (rCfg.u32LidtPolicy > LIDT_DENY)
        return Status::FAILED;

    const bool bNeedsGate = rCfg.bEnabled && rCfg.u32LidtPolicy != LIDT_ALLOW;
    const bool bCanGate = pBackend != nullptr &&
                          pBackend->Has_Desc_Table_Exit();

    // A deny/log policy without the descriptor-table exit would silently
    // pass LIDT through, so refuse instead of pretending to enforce it.
    if (bNeedsGate && !bCanGate)
        return Status::NOT_SUPPORTED;

    // Page protection needs the hook manager; with neither page protection
    // nor a gate there is nothing to enable.
    if (rCfg.bEnabled && rCfg.u32ProtectPages > 0 && pHooks == nullptr)
        return Status::NOT_SUPPORTED;
    if (rCfg.bEnabled && rCfg.u32ProtectPages == 0 && !bCanGate)
        return Status::NOT_SUPPORTED;

    // Snapshot before touching the previous configuration so a failed
    // capture leaves the old one intact. Pin the LP doing this SIDT now -
    // that's the slot this has to land in, not whoever's current later.
    IdtState oSnap = {};
    u32 u32CaptureLp = 0;
    if (rCfg.bEnabled) {
        u32CaptureLp = static_cast<u32>(KeGetCurrentProcessorNumberEx(nullptr));
        if (u32CaptureLp >= LpDirtyFlags::MAX_LPS) {
            ANIMUS_ERR("idt: LP %u exceeds the %u-LP snapshot array",
                       u32CaptureLp, LpDirtyFlags::MAX_LPS);
            return Status::FAILED;
        }
        const Status eCapture = Capture_Live(oSnap);
        if (eCapture != Status::OK) {
            ANIMUS_WARN("idt: capture failed (base=0x%llx)",
                        static_cast<unsigned long long>(oSnap.u64Base));
            return eCapture;
        }
    }

    const bool bHadGate = m_bHasLidtGate;
    const bool bGateNow = rCfg.bEnabled && bCanGate;

    // Drop the old page protection before installing the new one. This is
    // done outside the module lock: Release_Protection takes the hook
    // manager lock itself.
    const Status eRelease = Release_Protection();
    if (eRelease != Status::OK) {
        // Refuse the reconfigure outright: some old pages are still RX with
        // a live handler, and Apply_Protection would overwrite the only
        // bookkeeping that tracks them. The existing config stays in force.
        ANIMUS_ERR("idt: cannot release previous protection; reconfigure refused");
        return eRelease;
    }

    if (bHadGate && !bGateNow && m_pBackend)
        m_pBackend->Disable_Desc_Table_Exit(ANIMUS_IDT_DESC_REG_IDTR);

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    m_oConfig       = rCfg;
    if (rCfg.bEnabled)
        // disabling keeps this LP's slot for a later Verify from the same LP.
        m_aSnapshots[u32CaptureLp] = oSnap;
    m_pBackend      = pBackend;
    m_pHooks        = pHooks;
    m_bHasLidtGate  = bGateNow;
    InterlockedExchange(&m_lRepairPending, 0);
    InterlockedExchange(&m_lRecapturePending, 0);
    KeReleaseSpinLock(&m_oLock, oldIrql);

    if (!rCfg.bEnabled) {
        ANIMUS_INFO("idt: guard disabled");
        return Status::OK;
    }

    bool bProtected = false;
    if (rCfg.u32ProtectPages > 0) {
        const Status eProt = Apply_Protection(oSnap.u64Base, oSnap.u16Limit,
                                              cpu::Read_Cr3());
        if (eProt != Status::OK) {
            KIRQL eIrql;
            KeAcquireSpinLock(&m_oLock, &eIrql);
            m_oConfig.bEnabled = false;
            m_bHasLidtGate = false;
            KeReleaseSpinLock(&m_oLock, eIrql);
            if (bGateNow && pBackend)
                pBackend->Disable_Desc_Table_Exit(ANIMUS_IDT_DESC_REG_IDTR);
            ANIMUS_ERR("idt: page protection failed");
            return eProt;
        }
        bProtected = true;
    }

    if (bGateNow && pBackend) {
        pBackend->Enable_Desc_Table_Exit(ANIMUS_IDT_DESC_REG_IDTR);
    }

    // Ask for an exit soon so the lazy descriptor-table toggle and the
    // deferred SLAT flush land without waiting for unrelated guest activity.
    if (pBackend && (bGateNow || bProtected))
        pBackend->Request_Immediate_Exit();

    ANIMUS_INFO("idt: guard enabled (lp=%u base=0x%llx limit=0x%x pages=%u "
                "repair=%u lidt=%u targetpid=%llu)",
                u32CaptureLp, static_cast<unsigned long long>(oSnap.u64Base),
                oSnap.u16Limit, rCfg.u32ProtectPages, rCfg.u32Repair,
                rCfg.u32LidtPolicy,
                static_cast<unsigned long long>(rCfg.u64TargetPid));
    return Status::OK;
}

Status IdtGuard::Apply_Protection(u64 u64Base, u16 u16Limit, u64 u64Cr3) {
    hook::HookManager* pHooks = nullptr;
    u32 u32Wanted = 0;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    pHooks   = m_pHooks;
    u32Wanted = m_oConfig.u32ProtectPages;
    KeReleaseSpinLock(&m_oLock, oldIrql);

    if (!pHooks || u32Wanted == 0)
        return Status::NOT_SUPPORTED;

    // Protect only the pages the table actually spans, up to the caller's
    // cap. A page-aligned 256-entry table is four pages, but the config caps
    // the guarded prefix at two.
    const u64 u64Start   = u64Base & ~0xFFFull;
    const u64 u64Last    = u64Base + static_cast<u64>(u16Limit);
    const u64 u64EndPage = (u64Last & ~0xFFFull) + PAGE_SIZE;
    u32 u32Span = static_cast<u32>((u64EndPage - u64Start) >> 12);
    if (u32Span == 0) u32Span = 1;
    if (u32Span > ANIMUS_IDT_MAX_PAGES) u32Span = ANIMUS_IDT_MAX_PAGES;
    if (u32Wanted > u32Span) u32Wanted = u32Span;

    Paddr aApplied[ANIMUS_IDT_MAX_PAGES] = {};
    u32 u32Applied = 0;
    bool bFailed = false;

    for (u32 i = 0; i < u32Wanted; ++i) {
        const u64 u64Va = u64Start + static_cast<u64>(i) * PAGE_SIZE;
        const mem::GvaTranslation t = mem::Translate_Gva(
            u64Cr3, u64Va, mem::Read_Physical_Safe);
        if (!t.bValid) {
            ANIMUS_WARN("idt: cannot translate IDT page 0x%llx",
                        static_cast<unsigned long long>(u64Va));
            bFailed = true;
            break;
        }
        const Paddr paPage = t.paPhys & ~0xFFFull;

        Status e = pHooks->Set_Page_Permissions(paPage, hook::PERM_RX);
        if (e != Status::OK) {
            bFailed = true;
            break;
        }
        e = pHooks->Set_Page_Handler(paPage, &IdtGuard::On_Page_Violation,
                                     this);
        if (e != Status::OK) {
            (void)pHooks->Set_Page_Permissions(paPage, hook::PERM_RWX);
            bFailed = true;
            break;
        }
        aApplied[u32Applied++] = paPage;
    }

    if (bFailed) {
        // Fallback: never publish a half-protected range. Without this the
        // earlier pages stayed RX but were still tracked as if the whole
        // requested span were guarded, and Configure() reported success.
        //
        // v8 audit, IDT rollback ordering: the old code cleared the
        // violation handler unconditionally and ignored the RWX restore's
        // result. If that restore failed, the page stayed execute-only
        // with no handler left watching it - any write now falls through
        // to whatever process-wide handler happens to be registered
        // (possibly none), instead of IdtGuard's own. Only detach the
        // handler once the permissions are confirmed back to RWX; a failed
        // restore keeps it attached so IdtGuard::On_Page_Violation still
        // sees and logs faults against this specific page.
        for (u32 i = 0; i < u32Applied; ++i) {
            const Status eRestore = pHooks->Set_Page_Permissions(aApplied[i], hook::PERM_RWX);
            if (eRestore == Status::OK) {
                pHooks->Clear_Page_Handler(aApplied[i]);
            } else {
                ANIMUS_ERR("idt: rollback could not restore RWX at GPA 0x%llx "
                           "(status=%s); leaving IdtGuard's handler attached",
                           aApplied[i], Status_Name(eRestore));
            }
        }
        InterlockedExchange(&m_lFlushPending, 1);
        ANIMUS_ERR("idt: protection failed after %u page(s); rolled back",
                   u32Applied);
        return Status::FAILED;
    }

    if (u32Applied == 0) {
        ANIMUS_WARN("idt: no IDT page could be protected");
        return Status::FAILED;
    }

    KeAcquireSpinLock(&m_oLock, &oldIrql);
    for (u32 i = 0; i < u32Applied; ++i)
        m_aProtectedPage[i] = aApplied[i];
    m_u32ProtectedCount = u32Applied;
    KeReleaseSpinLock(&m_oLock, oldIrql);

    // Marked dirty from guest context: the next VM exit flushes the SLAT.
    InterlockedExchange(&m_lFlushPending, 1);
    return Status::OK;
}

Status IdtGuard::Release_Protection() {
    Paddr aPages[ANIMUS_IDT_MAX_PAGES] = {};
    u32 u32Count = 0;
    hook::HookManager* pHooks = nullptr;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    u32Count = m_u32ProtectedCount;
    pHooks   = m_pHooks;
    for (u32 i = 0; i < u32Count; ++i)
        aPages[i] = m_aProtectedPage[i];
    KeReleaseSpinLock(&m_oLock, oldIrql);

    if (!pHooks || u32Count == 0)
        return Status::OK;

    // Restore RWX BEFORE dropping the page handler. A failed restore is not
    // a successful disable: dropping the handler first used to leave the
    // page RX with no guard-specific handler, so the next guest write fell
    // into the generic W^X deny path instead of the IDT response. Keep both
    // the handler and the bookkeeping entry for any page that fails.
    Paddr aRetained[ANIMUS_IDT_MAX_PAGES] = {};
    u32 u32Retained = 0;
    for (u32 i = 0; i < u32Count; ++i) {
        if (pHooks->Set_Page_Permissions(aPages[i], hook::PERM_RWX) == Status::OK) {
            pHooks->Clear_Page_Handler(aPages[i]);
            continue;
        }
        (void)pHooks->Set_Page_Handler(aPages[i], &IdtGuard::On_Page_Violation,
                                       this);
        aRetained[u32Retained++] = aPages[i];
    }

    KeAcquireSpinLock(&m_oLock, &oldIrql);
    for (u32 i = 0; i < u32Retained; ++i)
        m_aProtectedPage[i] = aRetained[i];
    m_u32ProtectedCount = u32Retained;
    KeReleaseSpinLock(&m_oLock, oldIrql);

    InterlockedExchange(&m_lFlushPending, 1);

    if (u32Retained != 0) {
        ANIMUS_ERR("idt: RWX restore failed on %u page(s); guard retains them",
                   u32Retained);
        return Status::FAILED;
    }
    return Status::OK;
}

bool IdtGuard::Take_Flush_Pending() {
    return InterlockedExchange(&m_lFlushPending, 0) != 0;
}

// -----------------------------------------------------------------------
// Query / Verify
// -----------------------------------------------------------------------

Status IdtGuard::Query(IdtState& rOut) const {
    RtlZeroMemory(&rOut, sizeof(rOut));

    const u32 u32Lp = static_cast<u32>(KeGetCurrentProcessorNumberEx(nullptr));
    if (u32Lp >= LpDirtyFlags::MAX_LPS)
        return Status::FAILED;

    KIRQL oldIrql;
    KeAcquireSpinLock(&const_cast<IdtGuard*>(this)->m_oLock, &oldIrql);
    rOut = m_aSnapshots[u32Lp];
    KeReleaseSpinLock(&const_cast<IdtGuard*>(this)->m_oLock, oldIrql);
    return rOut.u32Valid ? Status::OK : Status::FAILED;
}

Status IdtGuard::Verify(IdtVerifyResult& rOut, bool bRestore) {
    RtlZeroMemory(&rOut, sizeof(rOut));

    // Snapshot read and the live SIDT below both need the same LP's slot.
    const u32 u32Lp = static_cast<u32>(KeGetCurrentProcessorNumberEx(nullptr));
    if (u32Lp >= LpDirtyFlags::MAX_LPS)
        return Status::FAILED;

    // One 4 KiB snapshot copy. The live table is read gate by gate into a
    // 16-byte buffer so this never needs a second full copy on the stack.
    IdtState oSnap = {};
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    oSnap = m_aSnapshots[u32Lp];
    KeReleaseSpinLock(&m_oLock, oldIrql);

    if (!oSnap.u32Valid)
        return Status::FAILED;
    rOut.u32Valid = 1;

    cpu::DescTableReg oIdtr = {};
    cpu::Asm_Sidt(&oIdtr);
    const u64 u64Cr3 = cpu::Read_Cr3();

    rOut.u64SnapshotBase  = oSnap.u64Base;
    rOut.u64CurrentBase   = oIdtr.u64Base;
    rOut.u16SnapshotLimit = oSnap.u16Limit;
    rOut.u16CurrentLimit  = oIdtr.u16Limit;

    if (oSnap.u64Base != oIdtr.u64Base ||
        oSnap.u16Limit != oIdtr.u16Limit) {
        rOut.u32BaseChanged = 1;
        return Status::OK;
    }

    u32 u32Compared = Gate_Count(oIdtr.u16Limit);
    if (u32Compared > oSnap.u16Count)
        u32Compared = oSnap.u16Count;
    rOut.u32Compared = u32Compared;
    rOut.u16SnapshotCount = oSnap.u16Count;

    u32 u32Changed = 0;
    u32 u32First = ~0u;
    u32 u32LiveRead = 0;
    for (u32 i = 0; i < u32Compared; ++i) {
        u8 aLive[ANIMUS_IDT_DESC_SIZE] = {};
        const u64 u64Va = oSnap.u64Base +
                          static_cast<u64>(i) * ANIMUS_IDT_DESC_SIZE;
        if (!Read_Guest_Safe(u64Cr3, u64Va, aLive, sizeof(aLive)))
            break;
        ++u32LiveRead;
        if (RtlCompareMemory(oSnap.aRaw[i], aLive,
                             ANIMUS_IDT_DESC_SIZE) == ANIMUS_IDT_DESC_SIZE)
            continue;
        if (u32First == ~0u)
            u32First = i;
        ++u32Changed;
    }
    rOut.u16CurrentCount = static_cast<u16>(u32LiveRead);
    rOut.u32Changed = u32Changed;
    rOut.u32FirstVector = u32First;

    if (!bRestore || u32Changed == 0)
        return Status::OK;

    u32 u32Restored = 0;
    for (u32 i = 0; i < u32Compared; ++i) {
        u8 aLive[ANIMUS_IDT_DESC_SIZE] = {};
        const u64 u64Va = oSnap.u64Base +
                          static_cast<u64>(i) * ANIMUS_IDT_DESC_SIZE;
        if (!Read_Guest_Safe(u64Cr3, u64Va, aLive, sizeof(aLive)))
            continue;
        if (RtlCompareMemory(oSnap.aRaw[i], aLive,
                             ANIMUS_IDT_DESC_SIZE) == ANIMUS_IDT_DESC_SIZE)
            continue;

        const mem::GvaTranslation t = mem::Translate_Gva(u64Cr3, u64Va);
        if (t.bValid &&
            mem::Write_Physical(t.paPhys, oSnap.aRaw[i], ANIMUS_IDT_DESC_SIZE))
            ++u32Restored;
    }
    rOut.u32Restored = u32Restored;

    if (u32Changed > 0 && u32Restored == 0)
        return Status::FAILED;
    return Status::OK;
}

// -----------------------------------------------------------------------
// LIDT gate
// -----------------------------------------------------------------------

bool IdtGuard::In_Scope(u64 u64Cr3) const {
    if (m_oConfig.u64TargetPid == 0)
        return true;

    u64 u64Pid = 0;
    const bool bTracked = process::Process_Track().Is_Tracked_Cr3(u64Cr3,
                                                                   &u64Pid);
    if (m_oConfig.u64TargetPid == ~0ull)
        return bTracked && process::Process_Track().Is_Tracked_Pid(u64Pid);
    return bTracked && u64Pid == m_oConfig.u64TargetPid;
}

LidtDecision IdtGuard::Decide_Lidt(u64 u64Cr3) {
    if (!m_oConfig.bEnabled)
        return LidtDecision::PASS;

    const bool bInScope = In_Scope(u64Cr3);

    if (bInScope && m_oConfig.u32LidtPolicy == LIDT_DENY) {
        Increment_U64(m_u64LidtDenied);
        ANIMUS_WARN("idt: LIDT denied (cr3=0x%llx)",
                    static_cast<unsigned long long>(u64Cr3));
        return LidtDecision::DENY;
    }

    if (bInScope) {
        if (m_oConfig.u32LidtPolicy == LIDT_LOG) {
            Increment_U64(m_u64LidtLogged);
            ANIMUS_DEBUG("idt: LIDT logged (cr3=0x%llx)",
                         static_cast<unsigned long long>(u64Cr3));
        } else {
            Increment_U64(m_u64LidtAllowed);
        }
    }

    // The trampoline lets the guest execute the LIDT natively; the MTF
    // completion re-snapshots whatever IDTR it installed.
    InterlockedExchange(&m_lRecapturePending, 1);
    return LidtDecision::EXECUTE;
}

bool IdtGuard::On_Mtf_Complete(u64 u64IdtBase, u16 u16IdtLimit,
                               u64 u64Cr3) {
    if (!m_oConfig.bEnabled) {
        InterlockedExchange(&m_lRepairPending, 0);
        InterlockedExchange(&m_lRecapturePending, 0);
        return false;
    }

    // See platform/irql_guard.hpp. Must check before consuming the pending
    // flags - skipping here has to leave them armed, not clear them, so a
    // later completion at a safe IRQL still does the repair/recapture.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("idt: skipping repair/recapture - host IRQL above "
                   "DISPATCH_LEVEL");
        return false;
    }

    const LONG lRepair = InterlockedExchange(&m_lRepairPending, 0);
    const LONG lRecapture = InterlockedExchange(&m_lRecapturePending, 0);
    if (lRepair == 0 && lRecapture == 0)
        return false;

    const u32 u32Lp = static_cast<u32>(KeGetCurrentProcessorNumberEx(nullptr));
    if (u32Lp >= LpDirtyFlags::MAX_LPS) {
        ANIMUS_ERR("idt: LP %u exceeds the %u-LP snapshot array; dropping "
                   "pending repair/recapture", u32Lp, LpDirtyFlags::MAX_LPS);
        return false;
    }

    if (lRepair != 0 && m_oConfig.u32Repair != 0)
        Repair_Snapshot(u64IdtBase, u16IdtLimit, u64Cr3, u32Lp);

    if (lRecapture != 0) {
        IdtState oNew = {};
        if (Capture_From(oNew, u64IdtBase, u16IdtLimit, u64Cr3, true) ==
            Status::OK) {
            KIRQL oldIrql;
            KeAcquireSpinLock(&m_oLock, &oldIrql);
            m_aSnapshots[u32Lp] = oNew;
            const bool bProtect = m_oConfig.u32ProtectPages > 0;
            KeReleaseSpinLock(&m_oLock, oldIrql);
            Increment_U64(m_u64Recaptures);

            if (bProtect) {
                // The new IDTR may point at different pages; move the
                // guarded pages with it.
                Release_Protection();
                (void)Apply_Protection(u64IdtBase, u16IdtLimit, u64Cr3);
            }
        }
    }
    return true;
}

void IdtGuard::Repair_Snapshot(u64 u64IdtBase, u16 u16IdtLimit,
                               u64 u64Cr3, u32 u32Lp) {
    // u32Lp already resolved and bounds-checked by On_Mtf_Complete.
    IdtState oSnap = {};
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    oSnap = m_aSnapshots[u32Lp];
    KeReleaseSpinLock(&m_oLock, oldIrql);

    if (!oSnap.u32Valid)
        return;

    // The table moved: the recapture path replaces the snapshot, and there
    // is nothing meaningful to repair at the old address.
    if (oSnap.u64Base != u64IdtBase || oSnap.u16Limit != u16IdtLimit)
        return;

    u32 u32Count = oSnap.u16Count;
    const u32 u32Live = Gate_Count(u16IdtLimit);
    if (u32Live < u32Count)
        u32Count = u32Live;

    u32 u32Repaired = 0;
    for (u32 i = 0; i < u32Count; ++i) {
        u8 aRaw[ANIMUS_IDT_DESC_SIZE] = {};
        const u64 u64Va = u64IdtBase +
                          static_cast<u64>(i) * ANIMUS_IDT_DESC_SIZE;
        if (!Read_Guest_Safe(u64Cr3, u64Va, aRaw, sizeof(aRaw)))
            continue;
        if (RtlCompareMemory(aRaw, oSnap.aRaw[i], ANIMUS_IDT_DESC_SIZE) ==
            ANIMUS_IDT_DESC_SIZE)
            continue;

        const mem::GvaTranslation t = mem::Translate_Gva(
            u64Cr3, u64Va, mem::Read_Physical_Safe);
        if (t.bValid &&
            mem::Write_Physical(t.paPhys, oSnap.aRaw[i],
                                ANIMUS_IDT_DESC_SIZE))
            ++u32Repaired;
    }

    if (u32Repaired > 0) {
        Add_U64(m_u64Repairs, u32Repaired);
        ANIMUS_WARN("idt: repaired %u tampered descriptor(s)",
                    u32Repaired);
    }
}

// -----------------------------------------------------------------------
// Page-fault callback (runs under the hook manager's spinlock)
// -----------------------------------------------------------------------

hook::ViolationAction IdtGuard::On_Page_Violation(
    const hook::ViolationInfo& rInfo, void* pCtx) {
    auto* pSelf = static_cast<IdtGuard*>(pCtx);
    if (!pSelf)
        return hook::ACTION_ALLOW;

    Increment_U64(pSelf->m_u64Violations);

    if (rInfo.bWrite && pSelf->m_oConfig.u32Repair != 0 &&
        pSelf->m_oConfig.bEnabled) {
        InterlockedExchange(&pSelf->m_lRepairPending, 1);
    }

    // Always allow: HookManager::ACTION_DENY only logs, so a denied write
    // would be retried by the guest forever. Grant RWX for this one
    // instruction; the MTF path restores RX and (optionally) the snapshot.
    return hook::ACTION_ALLOW;
}

// -----------------------------------------------------------------------
// Counters
// -----------------------------------------------------------------------

u64 IdtGuard::Idt_Violations() const { return Read_U64_Counter(m_u64Violations); }
u64 IdtGuard::Idt_Repairs() const { return Read_U64_Counter(m_u64Repairs); }
u64 IdtGuard::Idt_Lidt_Allowed() const { return Read_U64_Counter(m_u64LidtAllowed); }
u64 IdtGuard::Idt_Lidt_Logged() const { return Read_U64_Counter(m_u64LidtLogged); }
u64 IdtGuard::Idt_Lidt_Denied() const { return Read_U64_Counter(m_u64LidtDenied); }
u64 IdtGuard::Idt_Recaptures() const { return Read_U64_Counter(m_u64Recaptures); }

} // namespace animus::idt
