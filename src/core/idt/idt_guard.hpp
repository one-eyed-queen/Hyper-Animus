// SPDX-License-Identifier: MIT
//
// optional IDT guard: snapshot the guest IDT, verify it, respond to tamper.
// taken from the hv-src fork's IDT emulation but without its host-IDT
// shadow, hardcoded handler addresses or unconditional desc-table exiting.
//
// three knobs, all caller-set, all off by default:
//
//   protectPages  SIDT the current LP's IDT and mark the first N descriptor
//                 pages r+x via the hook manager. a guest write faults, the
//                 handler records it and (if repair is on) puts the snapshot
//                 descriptors back at the next MTF/#DB.
//   lidtPolicy    VMX only: trap LIDT (and the other desc-table accesses the
//                 shared secondary bit covers while the guard is on) through
//                 a one-instruction MTF trampoline. ALLOW runs + re-snaps,
//                 LOG does that and counts, DENY injects #GP without advancing
//                 RIP. SVM has no trampoline here so anything but ALLOW is
//                 rejected at configure time.
//   targetPid    PID scope for the LIDT call - same 0=all / ~0=registry / pid
//                 convention as the rest. page protection is system-wide
//                 since the IDT is system state.
//
// snapshot is genuinely per-LP now: m_aSnapshots holds one slot per LP,
// indexed by KeGetCurrentProcessorNumberEx(nullptr), capped at
// LpDirtyFlags::MAX_LPS (virtualization.hpp). Configure/Query/Verify/the
// MTF repair path all read and write the calling LP's own slot - run
// configure once per LP to populate each one. Page protection stays
// global (one SLAT) regardless of which LPs have a populated slot.
//
// locking: the page handler runs under the hook manager spinlock so it only
// touches Interlocked counters and never takes our lock. Configure/Verify/
// On_Mtf_Complete build state outside the lock and publish under it, and
// none hold it while calling the hook manager (would invert lock order
// against Handle_Violation). m_oLock guards the whole m_aSnapshots array as
// one unit. On_Mtf_Complete also checks irql::Safe_To_Lock() first, since
// it runs on the VM-exit path and can arrive above DISPATCH_LEVEL.

#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../hook/hook.hpp"
#include "../backend/virtualization.hpp"  // LpDirtyFlags::MAX_LPS

namespace animus {

class IVirtualization;

namespace idt {

// A 16-byte x86-64 IDT gate (interrupt/trap gate or task gate).
constexpr u32 ANIMUS_IDT_DESC_SIZE    = 16;
constexpr u32 ANIMUS_IDT_MAX_VECTORS  = 256;
constexpr u32 ANIMUS_IDT_MAX_PAGES    = 2;

// Backend descriptor-register numbering: GDTR=0, IDTR=1, LDTR=2, TR=3
// (matches driver/ioctl.hpp's ANIMUS_DESC_* and IVirtualization's
// Enable_Desc_Table_Exit).
constexpr u32 ANIMUS_IDT_DESC_REG_IDTR = 1;

enum LidtPolicy : u32 {
    LIDT_ALLOW = 0,   // execute, re-snapshot, no accounting
    LIDT_LOG   = 1,   // execute, re-snapshot, count the event
    LIDT_DENY  = 2,   // inject #GP, RIP unchanged
};

enum class LidtDecision : u32 {
    PASS    = 0,   // guard disabled: leave the debugger's skip path alone
    EXECUTE = 1,   // pass through one instruction via the MTF trampoline
    DENY    = 2,   // inject #GP
};

// Decoded view of one gate. Presentational only: the snapshot stores the
// raw 16 bytes and decodes on demand so it fits comfortably on a kernel
// stack (256 x 16 = 4 KiB, not 256 x 40 = 10 KiB).
struct IdtEntry {
    u64 u64Offset;      // handler virtual address (assembled from the raw gate)
    u64 u64RawLow;      // bytes 0..7 of the gate, verbatim
    u64 u64RawHigh;     // bytes 8..15 of the gate, verbatim
    u16 u16Selector;
    u8  u8Ist;          // interrupt-stack-table index
    u8  u8Type;         // 0xE = interrupt gate, 0xF = trap gate
    u8  u8Dpl;
    u8  u8Present;
    u16 _pad;
};

struct IdtState {
    u64 u64Base;
    u16 u16Limit;
    u16 u16Count;       // successfully captured descriptors
    u32 u32Valid;
    u32 _pad;
    u8  aRaw[ANIMUS_IDT_MAX_VECTORS][ANIMUS_IDT_DESC_SIZE];
};

struct IdtGuardConfig {
    bool bEnabled       = false;
    u32  u32ProtectPages = 0;          // 0..ANIMUS_IDT_MAX_PAGES
    u32  u32Repair       = 0;          // 1 = restore snapshot gates after a write
    u32  u32LidtPolicy   = LIDT_ALLOW;
    u32  _pad            = 0;
    u64  u64TargetPid    = 0;          // 0 = all; ~0 = registry; else pid
};

struct IdtVerifyResult {
    u32 u32Valid;          // a snapshot exists
    u32 u32BaseChanged;    // live IDTR base differs from the snapshot base
    u32 u32Changed;        // descriptors differing from the snapshot
    u32 u32Restored;       // descriptors written back (verify restore)
    u32 u32Compared;       // descriptors compared
    u32 u32FirstVector;
    u64 u64SnapshotBase;
    u64 u64CurrentBase;
    u16 u16SnapshotLimit;
    u16 u16CurrentLimit;
    u16 u16SnapshotCount;
    u16 u16CurrentCount;
};

class IdtGuard {
public:
    // Replace the configuration wholesale. Enabling captures the current
    // processor's IDT (SIDT + guest-physical reads) and applies page
    // protection through pHooks. pBackend is only needed for the LIDT
    // trampoline and may be null when the policy is ALLOW.
    static Status Configure(const IdtGuardConfig& rCfg,
                            IVirtualization* pBackend,
                            hook::HookManager* pHooks);

    const IdtGuardConfig& Get_Config() const { return m_oConfig; }
    bool Is_Enabled() const { return m_oConfig.bEnabled; }

    // Stored snapshot (Query) and a fresh SIDT capture (Capture_Live).
    // Query returns the calling LP's own slot - call from the same LP
    // Configure() ran on to see that LP's data.
    Status Query(IdtState& rOut) const;
    Status Capture_Live(IdtState& rOut) const;

    // Compare the live IDT against the snapshot, both scoped to the
    // calling LP's own slot. With bRestore, changed descriptors are
    // written back when the base and limit still match.
    Status Verify(IdtVerifyResult& rOut, bool bRestore);

    // LIDT gate: called from the descriptor-table VM-exit. When the guard is
    // disabled this returns PASS so the pre-existing debugger skip path is
    // unchanged; when enabled, ALLOW/LOG return EXECUTE (one-instruction MTF
    // pass-through) and DENY returns DENY.
    LidtDecision Decide_Lidt(u64 u64Cr3);

    // True when the active backend advertises the descriptor-table exit
    // needed to gate LIDT (VMX secondary control). Page protection and
    // Verify work without it.
    bool Has_Lidt_Gate() const { return m_bHasLidtGate; }

    // MTF/#DB completion: restore tampered descriptors / re-snapshot after a
    // trampolined LIDT. u64IdtBase/u16IdtLimit are the guest IDTR values the
    // backend read from the VMCS/VMCB (root-mode SIDT would read the host).
    // Repair and re-snapshot both operate on the calling LP's own slot.
    // Returns true when this module consumed a pending repair/re-snapshot,
    // so SVM knows whether the #DB was ours before clearing TF. Checks
    // irql::Safe_To_Lock() first; when unsafe, both pending flags stay
    // armed for a later completion instead of being dropped.
    bool On_Mtf_Complete(u64 u64IdtBase, u16 u16IdtLimit, u64 u64Cr3);

    // A page-permission change from the IOCTL path runs in guest context,
    // where INVEPT/NPT invalidation is not legal. The next VM exit picks
    // this flag up and flushes the SLAT from root mode.
    bool Take_Flush_Pending();

    // Per-page hook handler registered for each protected IDT page.
    static hook::ViolationAction On_Page_Violation(
        const hook::ViolationInfo& rInfo, void* pCtx);

    // Decode one raw gate. Public because the IOCTL query path renders the
    // stored raw snapshot.
    static void Decode_Gate(const u8 (&rRaw)[ANIMUS_IDT_DESC_SIZE],
                            IdtEntry& rEntry);

    u64 Idt_Violations() const;
    u64 Idt_Repairs() const;
    u64 Idt_Lidt_Allowed() const;
    u64 Idt_Lidt_Logged() const;
    u64 Idt_Lidt_Denied() const;
    u64 Idt_Recaptures() const;

private:
    IdtGuardConfig m_oConfig = {};
    // One slot per LP (see the per-LP comment above). Fixed-size rather
    // than pool-allocated: g_oIdtGuard is a plain file-scope global with
    // no Init/Destroy hook to size or free a pool allocation against.
    // Costs ~1 MiB of .bss at 256 LPs, zero-filled.
    IdtState       m_aSnapshots[LpDirtyFlags::MAX_LPS] = {};
    KSPIN_LOCK     m_oLock = {};

    IVirtualization*    m_pBackend = nullptr;
    hook::HookManager*  m_pHooks   = nullptr;
    bool                m_bHasLidtGate = false;

    Paddr m_aProtectedPage[ANIMUS_IDT_MAX_PAGES] = {};
    u32   m_u32ProtectedCount = 0;

    volatile LONG m_lRepairPending    = 0;
    volatile LONG m_lRecapturePending = 0;
    volatile LONG m_lFlushPending     = 0;

    u64 m_u64Violations   = 0;
    u64 m_u64Repairs      = 0;
    u64 m_u64LidtAllowed  = 0;
    u64 m_u64LidtLogged   = 0;
    u64 m_u64LidtDenied   = 0;
    u64 m_u64Recaptures   = 0;

    bool In_Scope(u64 u64Cr3) const;

    static bool Read_Guest_Safe(u64 u64Cr3, u64 u64Va, void* pDst, u32 u32Size);
    static Status Capture_From(IdtState& rOut, u64 u64Base, u16 u16Limit,
                               u64 u64Cr3, bool bSafe);

    Status Apply_Protection(u64 u64Base, u16 u16Limit, u64 u64Cr3);
    // Restores RWX on every protected page. On failure the affected pages
    // keep their handler and bookkeeping entries, so callers can refuse a
    // reconfigure instead of reporting a disable that did not happen.
    Status Release_Protection();
    // u32Lp is the calling LP's index into m_aSnapshots, resolved once by
    // the caller (On_Mtf_Complete) rather than re-queried here.
    void   Repair_Snapshot(u64 u64IdtBase, u16 u16IdtLimit, u64 u64Cr3,
                           u32 u32Lp);
};

IdtGuard& Idt_Guard();

} // namespace idt
} // namespace animus
