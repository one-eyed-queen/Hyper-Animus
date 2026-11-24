// SPDX-License-Identifier: MIT
#include "after_scrub.hpp"
#include "../process/process_track.hpp"
#include "../../platform/memory/memory_mapper.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"
#include "../evade/syscall_scrub.hpp"

namespace animus::emulate {

static AfterScrub g_oAfterScrub;

AfterScrub& After_Scrub() { return g_oAfterScrub; }

// Set_Config (PASSIVE_LEVEL, via IOCTL) and Should_Arm (every LP's VM-exit
// path, already at DISPATCH_LEVEL) touched the same AfterScrubConfig with
// no synchronization - the same unsynchronized-config-struct bug class
// found in evade.cpp, just not flagged there. Guarded the
// same way: the writer takes the raising KeAcquireSpinLock (PASSIVE_LEVEL
// caller), the reader takes KeAcquireSpinLockAtDpcLevel (always already
// DISPATCH_LEVEL) and only holds it long enough to copy the struct out.
Status AfterScrub::Set_Config(const AfterScrubConfig& rCfg) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    m_oConfig = rCfg;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return Status::OK;
}

bool AfterScrub::Should_Arm(u64 u64SyscallNum, u64 u64Pid, u64 u64Tid) const {
    // Scope is (syscall, pid); the tid is carried for the arming path's
    // record and is not a discriminator here.
    UNREFERENCED_PARAMETER(u64Tid);
    AfterScrubConfig rCfg;
    KeAcquireSpinLockAtDpcLevel(&m_oLock);
    rCfg = m_oConfig;
    KeReleaseSpinLockFromDpcLevel(&m_oLock);
    if (!rCfg.bEnabled) return false;
    if (rCfg.u32ScrubbedSyscallCount == 0) return false;

    bool bInSet = false;
    for (u32 i = 0; i < rCfg.u32ScrubbedSyscallCount; ++i) {
        if (rCfg.au32ScrubbedSyscalls[i] == static_cast<u32>(u64SyscallNum)) {
            bInSet = true;
            break;
        }
    }
    if (!bInSet) return false;

    // PID scope: 0 = every process; ~0 = the set registered via the process
    // finder; anything else = exactly that PID.
    if (rCfg.u64TargetPid == 0) return true;
    if (rCfg.u64TargetPid == ~0ull) return process::Process_Track().Is_Tracked_Pid(u64Pid);
    return u64Pid == rCfg.u64TargetPid;
}

void AfterScrub::Arm(Vcpu& rVcpu, const AfterScrubPending& rPending) {
    AfterScrubPending& rP = rVcpu.oAfterScrub;
    rP.bArmed       = rPending.bArmed;
    rP.u64SyscallNum = rPending.u64SyscallNum;
    rP.u64OutPtr    = rPending.u64OutPtr;
    rP.u64OutLen    = rPending.u64OutLen;
    rP.u64Arg0      = rPending.u64Arg0;
    rP.u64Cr3       = rPending.u64Cr3;
    rP.u64Pid       = rPending.u64Pid;
    rP.u64Tid       = rPending.u64Tid;
    rP.u32CoreId    = rPending.u32CoreId;

    // See platform/irql_guard.hpp. The per-VCPU arm state above is already
    // set either way - only this stats counter is skipped.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("after_scrub: skipping arm-counter update - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    ++m_u64Arms;
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

void AfterScrub::Disarm(Vcpu& rVcpu) {
    rVcpu.oAfterScrub = AfterScrubPending();
}

bool AfterScrub::Should_Scrub(Vcpu& rVcpu, u64 u64Tid) const {
    return rVcpu.oAfterScrub.bArmed && rVcpu.oAfterScrub.u64Tid == u64Tid;
}

Status AfterScrub::Scrub(Vcpu& rVcpu) {
    AfterScrubPending oPending = rVcpu.oAfterScrub;
    if (!oPending.bArmed) return Status::OK;

    // Consume the pending context either way: the #DB already fired for it,
    // so the outcome is now ours to record.
    rVcpu.oAfterScrub = AfterScrubPending();

    // See platform/irql_guard.hpp. This syscall return goes un-scrubbed -
    // same "drop" outcome the thread-mismatch/no-class-match paths below
    // already report via Status::OK.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("after_scrub: skipping scrub - host IRQL above DISPATCH_LEVEL");
        return Status::OK;
    }

    if (oPending.u64Tid != reinterpret_cast<u64>(PsGetCurrentThreadId())) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&m_oLock, &oldIrql);
        ++m_u64Dropped;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return Status::OK;
    }

    // NtQuerySystemInformation's output shape depends on its
    // SystemInformationClass argument (u64Arg0), not its syscall number -
    // route the classes evade::SyscallScrub knows need more than "zero
    // the front" through its dedicated handlers instead of the generic
    // syscall-number-keyed dispatch below. Gated on syscall == 0x5C
    // (NtQuerySystemInformation) so a non-NQSI syscall whose arg0 just
    // happens to be 35 or 103 doesn't get its unrelated output buffer
    // overwritten with a kernel-debugger / code-integrity reply.
    // Reuses the same ScrubClass bits in u32ClassMask so there is no
    // second config surface for the caller to learn.
    constexpr u64 SYSCALL_NT_QUERY_SYSTEM_INFORMATION = 0x5C;
    if (oPending.u64SyscallNum == SYSCALL_NT_QUERY_SYSTEM_INFORMATION &&
        evade::SyscallScrub::Has_Class_Scrub(oPending.u64Arg0)) {
        const ScrubClass eArgClass = (oPending.u64Arg0 == evade::SYSTEM_INFO_CLASS_KERNEL_DEBUGGER)
            ? ScrubClass::KERNEL_DEBUGGER_INFO : ScrubClass::CODE_INTEGRITY;
        bool bClassEnabled;
        {
            KIRQL oldIrql;
            KeAcquireSpinLock(&m_oLock, &oldIrql);
            bClassEnabled = (m_oConfig.u32ClassMask & (1u << static_cast<u32>(eArgClass))) != 0;
            KeReleaseSpinLock(&m_oLock, oldIrql);
        }
        if (!bClassEnabled) {
            KIRQL oldIrql;
            KeAcquireSpinLock(&m_oLock, &oldIrql);
            ++m_u64Dropped;
            KeReleaseSpinLock(&m_oLock, oldIrql);
            return Status::OK;
        }
        const Status eResult = evade::SyscallScrub::Scrub(oPending);
        KIRQL oldIrql;
        KeAcquireSpinLock(&m_oLock, &oldIrql);
        if (eResult == Status::OK) ++m_u64Applied; else ++m_u64Failures;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return eResult;
    }

    // oPending.u64Arg0 also disambiguates here: a syscall number alone
    // doesn't say which SystemInformationClass the caller asked for, and
    // blindly treating every NtQuerySystemInformation return as module-
    // info zeroed the front of whatever buffer any OTHER class happened
    // to hand back too.
    const ScrubClass eClass = Scrub_Class_For_Syscall(oPending.u64SyscallNum, oPending.u64Arg0);
    if (eClass == ScrubClass::NONE) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&m_oLock, &oldIrql);
        ++m_u64Dropped;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return Status::OK;
    }

    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&m_oLock, &oldIrql);
        const bool bClassEnabled =
            (m_oConfig.u32ClassMask & (1u << static_cast<u32>(eClass))) != 0;
        KeReleaseSpinLock(&m_oLock, oldIrql);

        if (!bClassEnabled) return Status::OK;
    }

    Status eResult = Status::FAILED;
    switch (eClass) {
    case ScrubClass::KERNEL_DEBUGGER_INFO:
        eResult = Scrub_Kernel_Debugger_Info(oPending);
        break;
    case ScrubClass::FILE_ATTRIBUTES:
        eResult = Scrub_File_Attributes(oPending);
        break;
    case ScrubClass::NTSTATUS:
        eResult = Scrub_NTSTATUS(oPending);
        break;
    case ScrubClass::SYSTEM_MODULE_INFO:
        eResult = Scrub_System_Module_Info(oPending);
        break;
    default:
        eResult = Status::NOT_SUPPORTED;
        break;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    if (eResult == Status::OK) ++m_u64Applied;
    else ++m_u64Failures;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return eResult;
}

u64 AfterScrub::Scrub_Arms() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Arms = m_u64Arms;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Arms;
}

u64 AfterScrub::Scrub_Applied() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Applied = m_u64Applied;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Applied;
}

u64 AfterScrub::Scrub_Dropped() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Dropped = m_u64Dropped;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Dropped;
}

u64 AfterScrub::Scrub_Failures() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Failures = m_u64Failures;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Failures;
}

Status AfterScrub::Scrub_Kernel_Debugger_Info(const AfterScrubPending& rPending) {
    return Scrub_Clean_Value(rPending);
}

Status AfterScrub::Scrub_File_Attributes(const AfterScrubPending& rPending) {
    return Scrub_Clean_Value(rPending);
}

Status AfterScrub::Scrub_NTSTATUS(const AfterScrubPending& rPending) {
    return Scrub_Clean_Value(rPending);
}

// SystemModuleInformation's output is RTL_PROCESS_MODULES: a leading
// ULONG NumberOfModules followed by a variable-length array. Every other
// class here already reduces "scrub" to the same generic move - zero the
// leading bytes the caller's code actually looks at - rather than a
// semantically precise per-field rewrite; zeroing this buffer's leading
// 8 bytes zeroes NumberOfModules, which presents "no modules" to the
// caller exactly as cleanly as the other three classes present a clean
// scalar. this was mapped to SYSTEM_MODULE_INFO
// but unconditionally returned NOT_SUPPORTED, making every arm on this
// syscall count as a failure despite being advertised as handled.
Status AfterScrub::Scrub_System_Module_Info(const AfterScrubPending& rPending) {
    return Scrub_Clean_Value(rPending);
}

Status AfterScrub::Scrub_Clean_Value(const AfterScrubPending& rPending) {
    // Scrub the caller-visible output field back to a clean value. The
    // buffer is guest memory reached through the armed context's guest
    // CR3; VA -> PA translation goes through the physical-read helper that
    // is safe at DISPATCH_LEVEL. No allocation, no waits, no synchronous
    // I/O - the exit path stays IRQL-safe.
    if (rPending.u64OutPtr == 0 || rPending.u64OutLen < 8) return Status::FAILED;

    // Write_Guest_Virtual splits the write at page boundaries. Translating
    // once and writing all 8 bytes to the first page's physical address
    // scribbled on the following physical page whenever u64OutPtr sat in the
    // last 1-7 bytes of a page - corrupting unrelated memory instead of the
    // caller's buffer, which is the one thing this function must get right.
    const u64 u64Clean = 0;
    if (!animus::mem::Write_Guest_Virtual(rPending.u64Cr3, rPending.u64OutPtr,
                                          &u64Clean, sizeof(u64Clean)))
        return Status::FAILED;
    return Status::OK;
}

ScrubClass Scrub_Class_For_Syscall(u64 u64SyscallNum, u64 u64Arg0) {
    switch (static_cast<u32>(u64SyscallNum)) {
    case 0x5C:   // NtQuerySystemInformation - arg0 is SystemInformationClass.
                 // Only route to SYSTEM_MODULE_INFO when the caller actually
                 // asked for SystemModuleInformation (11); every other class
                 // either goes through evade::SyscallScrub's dedicated
                 // handlers (see AfterScrub::Scrub) or isn't scrubbed at all -
                 // zeroing an unrelated class's output here would corrupt
                 // whatever that class actually returns.
        return (u64Arg0 == 11) ? ScrubClass::SYSTEM_MODULE_INFO : ScrubClass::NONE;
    default:
        return ScrubClass::NONE;
    }
}

} // namespace animus::emulate
