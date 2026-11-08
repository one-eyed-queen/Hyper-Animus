// SPDX-License-Identifier: MIT
#include "exit_trace.hpp"
#include "../process/process_track.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::trace {

namespace {

u64 Read_U64_Volatile(volatile u64& rValue) {
    return static_cast<u64>(InterlockedCompareExchange64(
        reinterpret_cast<volatile LONG64*>(&rValue), 0, 0));
}

void Increment_U64(volatile u64& rValue) {
    InterlockedIncrement64(reinterpret_cast<volatile LONG64*>(&rValue));
}

} // namespace

static ExitTrace g_oExitTrace;

ExitTrace& Exit_Trace() { return g_oExitTrace; }

// -----------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------

Status ExitTrace::Configure(const ExitTraceConfig& rCfg) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    m_oConfig = rCfg;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return Status::OK;
}

// -----------------------------------------------------------------------
// Producers
// -----------------------------------------------------------------------

bool ExitTrace::In_Scope(u64 u64Pid) const {
    if (m_oConfig.u64TargetPid == 0)
        return true;
    if (m_oConfig.u64TargetPid == ~0ull)
        return process::Process_Track().Is_Tracked_Pid(u64Pid);
    return u64Pid == m_oConfig.u64TargetPid;
}

void ExitTrace::Record(u16 u16Vendor, u32 u32Reason, u64 u64Rip,
                       u64 u64Cr3) {
    const u64 u64Pid =
        reinterpret_cast<u64>(PsGetCurrentProcessId());
    if (!In_Scope(u64Pid))
        return;

    ExitTraceEntry oEntry = {};
    oEntry.u64Tsc     = __rdtsc();
    oEntry.u64Rip     = u64Rip;
    oEntry.u64Cr3      = u64Cr3;
    oEntry.u64Pid      = u64Pid;
    oEntry.u32CoreId   = KeGetCurrentProcessorNumber();
    oEntry.u16Vendor   = u16Vendor;
    oEntry.u32Reason   = u32Reason;

    // See platform/irql_guard.hpp. Drop this record - same outcome as the
    // ring-full path below.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("exit_trace: skipping record - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    const u32 u32Next = (m_u32Head + 1) % RING_SIZE;
    if (u32Next == m_u32Tail) {
        ++m_u32Overflows;   // ring full: lose this record
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return;
    }
    m_aRing[m_u32Head] = oEntry;
    m_u32Head = u32Next;
    Increment_U64(m_u64Written);

    KeReleaseSpinLock(&m_oLock, oldIrql);
}

void ExitTrace::Record_Vmx(u32 u32Reason, u64 u64Rip, u64 u64Cr3) {
    if (!m_oConfig.bEnabled)
        return;
    Record(ANIMUS_VENDOR_VMX, u32Reason, u64Rip, u64Cr3);
}

void ExitTrace::Record_Svm(u64 u64Reason, u64 u64Rip, u64 u64Cr3) {
    if (!m_oConfig.bEnabled)
        return;
    Record(ANIMUS_VENDOR_SVM, static_cast<u32>(u64Reason), u64Rip, u64Cr3);
}

// -----------------------------------------------------------------------
// Drain
// -----------------------------------------------------------------------

u32 ExitTrace::Drain(ExitTraceEntry* pOut, u32 u32Max) {
    if (!pOut || u32Max == 0)
        return 0;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    u32 u32Drained = 0;
    while (u32Drained < u32Max && m_u32Tail != m_u32Head) {
        pOut[u32Drained++] = m_aRing[m_u32Tail];
        m_u32Tail = (m_u32Tail + 1) % RING_SIZE;
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u32Drained;
}

u64 ExitTrace::Total_Records() {
    return Read_U64_Volatile(m_u64Written);
}

} // namespace animus::trace
