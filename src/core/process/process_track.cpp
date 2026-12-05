// SPDX-License-Identifier: MIT
#include "process_track.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::process {

static ProcessTrack g_oTrack;

ProcessTrack& Process_Track() { return g_oTrack; }

Status ProcessTrack::Init() {
    RtlZeroMemory(m_aEntries, sizeof(m_aEntries));
    m_u32UnresolvedCount = 0;
    KeInitializeSpinLock(&m_oLock);
    return Status::OK;
}

void ProcessTrack::Destroy() {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    RtlZeroMemory(m_aEntries, sizeof(m_aEntries));
    m_u32UnresolvedCount = 0;
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

Status ProcessTrack::Track(u64 u64Pid) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    Status eStatus = Status::OUT_OF_MEMORY;
    for (u32 i = 0; i < MAX_TRACKED; ++i) {
        if (m_aEntries[i].bActive && m_aEntries[i].u64Pid == u64Pid) {
            eStatus = Status::OK;   // already tracked
            break;
        }
    }
    if (eStatus != Status::OK) {
        for (u32 i = 0; i < MAX_TRACKED; ++i) {
            if (!m_aEntries[i].bActive) {
                m_aEntries[i] = { u64Pid, 0, true };
                InterlockedIncrement(reinterpret_cast<volatile long*>(
                    const_cast<volatile u32*>(&m_u32UnresolvedCount)));
                eStatus = Status::OK;
                break;
            }
        }
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return eStatus;
}

Status ProcessTrack::Untrack(u64 u64Pid) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    Status eStatus = Status::FAILED;
    for (u32 i = 0; i < MAX_TRACKED; ++i) {
        if (m_aEntries[i].bActive && m_aEntries[i].u64Pid == u64Pid) {
            if (m_aEntries[i].u64Cr3 == 0) {
                InterlockedDecrement(reinterpret_cast<volatile long*>(
                    const_cast<volatile u32*>(&m_u32UnresolvedCount)));
            }
            m_aEntries[i] = {};
            eStatus = Status::OK;
            break;
        }
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return eStatus;
}

void ProcessTrack::Observe_Current(u64 u64CurrentCr3) {
    if (!m_u32UnresolvedCount)
        return;

    // See platform/irql_guard.hpp. Skip this observation; the next CPUID
    // exit at a safe IRQL resolves it instead.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("process_track: skipping CR3 observation - host IRQL above DISPATCH_LEVEL");
        return;
    }

    // PsGetCurrentProcessId() returns the PID
    // of the process that OWNS the current thread, not necessarily the
    // process whose address space is active right now - those diverge
    // when a thread is attached to a different process's address space
    // (KeStackAttachProcess), which is exactly the case this module
    // cares about, since what we actually want is "whose CR3 is this".
    // PsGetProcessId(PsGetCurrentProcess()) reads the thread's current
    // APC state, which tracks the attached process, not the owning one.
    const u64 u64Pid = reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess()));

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    for (u32 i = 0; i < MAX_TRACKED; ++i) {
        if (m_aEntries[i].bActive && m_aEntries[i].u64Cr3 == 0 &&
            m_aEntries[i].u64Pid == u64Pid) {
            m_aEntries[i].u64Cr3 = u64CurrentCr3;
            InterlockedDecrement(reinterpret_cast<volatile long*>(
                const_cast<volatile u32*>(&m_u32UnresolvedCount)));
            break;
        }
    }
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

bool ProcessTrack::Is_Tracked_Pid(u64 u64Pid) const {
    // See platform/irql_guard.hpp. "Not tracked", same as a genuine miss.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("process_track: skipping Is_Tracked_Pid - host IRQL above DISPATCH_LEVEL");
        return false;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    bool bFound = false;
    for (u32 i = 0; i < MAX_TRACKED; ++i) {
        if (m_aEntries[i].bActive && m_aEntries[i].u64Pid == u64Pid) {
            bFound = true;
            break;
        }
    }
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return bFound;
}

bool ProcessTrack::Is_Tracked_Cr3(u64 u64Cr3, u64* pOutPid) const {
    // See platform/irql_guard.hpp. "Not tracked", *pOutPid untouched.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("process_track: skipping Is_Tracked_Cr3 - host IRQL above DISPATCH_LEVEL");
        return false;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    bool bFound = false;
    for (u32 i = 0; i < MAX_TRACKED; ++i) {
        if (m_aEntries[i].bActive && m_aEntries[i].u64Cr3 != 0 &&
            m_aEntries[i].u64Cr3 == u64Cr3) {
            if (pOutPid) *pOutPid = m_aEntries[i].u64Pid;
            bFound = true;
            break;
        }
    }
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return bFound;
}

u32 ProcessTrack::List(TrackedProcess* pOut, u32 u32Max) const {
    if (!pOut || u32Max == 0)
        return 0;

    KIRQL oldIrql;
    KeAcquireSpinLock(&const_cast<ProcessTrack*>(this)->m_oLock, &oldIrql);

    u32 u32Count = 0;
    for (u32 i = 0; i < MAX_TRACKED && u32Count < u32Max; ++i) {
        const Entry& rEntry = m_aEntries[i];
        if (!rEntry.bActive)
            continue;
        pOut[u32Count].u64Pid     = rEntry.u64Pid;
        pOut[u32Count].u64Cr3     = rEntry.u64Cr3;
        pOut[u32Count].bResolved  = (rEntry.u64Cr3 != 0);
        ++u32Count;
    }

    KeReleaseSpinLock(&const_cast<ProcessTrack*>(this)->m_oLock, oldIrql);
    return u32Count;
}

} // namespace animus::process
