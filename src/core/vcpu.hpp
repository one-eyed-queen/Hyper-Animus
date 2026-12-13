// SPDX-License-Identifier: MIT
//
// per-logical-processor virtual CPU state.
//
// One Vcpu is allocated per LP before bring-up. The backend attaches its
// vendor-specific state block (VmxState / SvmState) to pVendorState during
// Setup_Vcpu. Fields are only accessed by code running on the owning LP
// (no locks needed unless explicitly noted otherwise).
#pragma once

#include <ntddk.h>
#include "../shared/types.hpp"
#include "exit/exit_reason.hpp"
#include "script/expr.hpp"

namespace animus {

class IVirtualization;
class ISlat;

// Per-VCPU syscall-after-scrub context (see core/emulate/after_scrub.hpp -
// the return-path scrub behind the EFER.SCE syscall hook).
//
// Defined here, by value, because Vcpu stores one inline: the old layout
// forward-declared this in vcpu.hpp and defined it in after_scrub.hpp,
// which made Vcpu contain an incomplete type and broke every translation
// unit that included vcpu.hpp first. Keeping the POD here breaks the
// vcpu.hpp <-> after_scrub.hpp include cycle without a dangling type.
struct AfterScrubPending {
    bool     bArmed     = false;
    u64      u64SyscallNum = 0;
    u64      u64OutPtr  = 0;
    u64      u64OutLen  = 0;
    // The syscall's own first argument (R10 at the `syscall` entry point -
    // ntdll's stub moves RCX there before trapping, since `syscall`
    // clobbers RCX). For NtQuerySystemInformation this is the
    // SystemInformationClass value; core/evade/syscall_scrub.cpp switches
    // on it to pick a scrub narrower than "zero the first 8 bytes".
    // Meaningless for a syscall number syscall_scrub.cpp doesn't
    // recognize - carried anyway so arming never has to guess which
    // syscalls will want it later.
    u64      u64Arg0    = 0;
    u64      u64Cr3     = 0;
    u64      u64Pid     = 0;
    u64      u64Tid     = 0;
    u32      u32CoreId  = 0;
};

// Lifecycle of a Vcpu across bring-up and tear-down:
//   IDLE -> ENABLING -> ACTIVE -> STOPPING -> IDLE
enum class VcpuState : u8 {
    IDLE,       // not started; backend not attached
    ENABLING,   // Enable_On_Cpu in progress on this LP
    ACTIVE,     // guest is running (only meaningful once Run() returns)
    STOPPING,   // Disable_On_Cpu in progress
};

// Per-VCPU TSC-reading normalisation bookkeeping (see core/spoof/
// timing_jitter.hpp - the implementation lives there; the state lives
// here so it dies with the VCPU and needs no locks).
struct TimingJitterState {
    u64  u64ThreadId        = 0;    // thread the synthetic clock is bound to
    u64  u64RevealedByRdtsc = 0;    // synthetic clock value shown to the guest
    bool bCpuidAfterRdtsc   = false;
};

struct Vcpu {
    // Index into the global LP array; set by Animus::Init_Vcpus().
    u32              u32Index     = 0;

    // Backend and SLAT assigned during Init. Owned by Animus; Vcpu borrows.
    IVirtualization* pBackend     = nullptr;
    ISlat*           pSlat        = nullptr;

    // Vendor-specific block allocated by Setup_Vcpu:
    //   Intel: points to a VmxState (VMXON region + VMCS region + host stack)
    //   AMD:   points to an SvmState (VMCB + host save area)
    // Null until Setup_Vcpu succeeds.
    void*            pVendorState = nullptr;

    // Lifecycle flag; transitions are atomic (InterlockedExchange8).
    VcpuState        eState       = VcpuState::IDLE;

    // IRQL at which the LP entered the guest loop; restored on exit.
    // Only meaningful while eState == ACTIVE.
    KIRQL            irqlSaved    = 0;

    // Set true by the exit handler when a fatal condition is detected;
    // the DPC routine tears down this LP and does not resume the guest.
    bool             bFatal       = false;

    // Human-readable result of the last bring-up attempt; set by
    // Enable_On_Cpu / Setup_Vcpu for diagnostic logging.
    const char*      szBringUpResult = "not attempted";

    // Per-VCPU exit statistics (updated by the exit handler on each VM exit).
    ExitStats        oExitStats      = {};

    // Per-VCPU guest-intended IA32_EFER view. Distinct from the VMCS/VMCB
    // value, which the EFER.SCE syscall hook keeps forcing to SCE=0: a guest
    // RDMSR of EFER must report this instead, or the hook leaves a visible
    // footprint. u32MtfPending-style placement: per-LP, lock-free.
    u64 u64GuestEferShadow = 0;

    TimingJitterState oJitterState = {};

    // Per-VCPU syscall-after-scrub context. Set by the EFER.SCE syscall
    // hook's #UD handler when a scrubbed syscall was emulated; consumed by
    // the #DB handler once the TF-forced SYSRET returns to user mode (see
    // core/emulate/after_scrub.hpp). Lock-free per-LP state, owner LP only.
    AfterScrubPending oAfterScrub;

    // Per-VCPU MTF pending hook index. When a shadow hook temporarily
    // switches to read-through, this records WHICH hook entry needs
    // restoring after the single-step completes. ~0u = none pending.
    // Per-VCPU (not shared) so concurrent violations on different LPs
    // don't clobber each other's restore target.
    u32              u32MtfPending   = ~0u;

    // HookEntry::u32Generation observed when u32MtfPending was armed. Slots
    // are tombstoned and reused, not compacted, so the index alone can name a
    // different hook by the time the MTF trap arrives; the generation makes a
    // stale pending restore a no-op instead of applying the wrong entry's
    // permissions.
    u32              u32MtfPendingGen = 0;

    // Highest ISlat::Invalidate_Generation() this LP has flushed. The exit
    // handler compares it against the shared generation and, in root mode,
    // invalidates its own translations when a request is outstanding.
    u32              u32SlatGenSeen  = 0;

    // Set by HookManager::Handle_Violation when a page's registered
    // handler returns ACTION_DENY, so the vendor-specific exit handler
    // (which owns the only vendor-correct way to inject an exception)
    // injects #GP on this LP's next VM-entry instead of just resuming the
    // guest at the same faulting instruction (a
    // bare "return true" with nothing injected and nothing re-permitted
    // just re-faults on the identical write forever). Per-VCPU for the
    // same reason u32MtfPending is: concurrent violations on different
    // LPs must not clobber each other's pending injection.
    bool             bPendingGpInject = false;

    // Snapshot of guest registers at the most recent VM-exit. Updated by
    // the exit handler (vendor-specific) before dispatching. Used by
    // IOCTL_GET_TRAP_FRAME to build a WinDbg-compatible KTRAP_FRAME.
    u64 u64LastRax = 0, u64LastRbx = 0, u64LastRcx = 0, u64LastRdx = 0;
    u64 u64LastRsi = 0, u64LastRdi = 0, u64LastRbp = 0, u64LastRsp = 0;
    u64 u64LastR8  = 0, u64LastR9  = 0, u64LastR10 = 0, u64LastR11 = 0;
    u64 u64LastR12 = 0, u64LastR13 = 0, u64LastR14 = 0, u64LastR15 = 0;
    u64 u64LastRip = 0, u64LastRflags = 0;
    u16 u16LastCs = 0, u16LastSs = 0, u16LastDs = 0, u16LastEs = 0;
    u16 u16LastFs = 0, u16LastGs = 0;
    u64 u64LastCr3 = 0;
    u64 u64LastDr0 = 0, u64LastDr1 = 0, u64LastDr2 = 0, u64LastDr3 = 0;
    u64 u64LastDr6 = 0, u64LastDr7 = 0;
    u64 u64LastGsBase = 0, u64LastFsBase = 0;
    u64 u64LastDebugCtl = 0;

    // hardware breakpoints were previously stored in a
    // single array shared across every LP on the backend singleton, and
    // Set_Hw_Breakpoint explicitly ignored its target-VCPU parameter - a
    // breakpoint "for VCPU 3" actually applied to whatever VCPU's exit
    // handler happened to run the lazy-apply code next. DR0-3/DR7 are
    // per-logical-processor hardware state, so the table belongs here,
    // on the owning Vcpu, matching the u32MtfPending fix above. Guarded
    // by oHwBpLock because the producer (an IOCTL thread, PASSIVE_LEVEL)
    // and the consumer (this VCPU's own VM-exit handler, DISPATCH_LEVEL)
    // still run on different LPs.
    // acCondition empty = unconditional (original behavior). When set, the
    // #DB this slot raises is evaluated against the guest's register
    // snapshot at that moment (see Is_Hw_Bp_Condition_Met in the vendor
    // backends) and only reaches the guest when it evaluates nonzero -
    // same semantics as a conditional breakpoint in a user-mode debugger.
    struct HwBreakpoint {
        u64  u64Address;
        u32  u32Condition;
        u32  u32Length;
        bool bEnabled;
        bool bHasCondition = false;
        char acCondition[script::ANIMUS_EXPR_MAX_LEN] = {};
    };
    HwBreakpoint aHwBp[4]   = {};   // guarded by oHwBpLock
    u32          u32DrDirty = 0;    // guarded by oHwBpLock
    KSPIN_LOCK   oHwBpLock  = {};

    // IOCTL_SINGLE_STEP / GDB 's': armed by the halt-spin loop when it
    // sees HaltedTask::SINGLE_STEP (sets RFLAGS.TF, releases this LP for
    // one instruction), consumed by the #DB handler once the TF trap
    // lands. bSingleStepDbWasEnabled records whether VECTOR_DB was
    // already in the exception bitmap before stepping forced it on, so
    // completion can restore rather than always clear it. Per-VCPU,
    // lock-free, owner LP only - same shape as u32MtfPending.
    bool bSingleStepPending      = false;
    bool bSingleStepDbWasEnabled = false;
};

} // namespace animus
