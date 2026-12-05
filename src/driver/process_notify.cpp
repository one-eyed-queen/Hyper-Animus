// SPDX-License-Identifier: MIT
#include "process_notify.hpp"
#include "../core/process/process_track.hpp"
#include "../platform/codex/codex.hpp"

namespace animus::driver {

namespace {

bool Is_Animus_Dll_Path(PUNICODE_STRING pFullPath) {
    if (!pFullPath || !pFullPath->Buffer || pFullPath->Length == 0)
        return false;

    // Last path component only - pFullPath is the full driver-visible
    // path, not just a filename.
    USHORT u16Start = pFullPath->Length;
    while (u16Start > 0 && pFullPath->Buffer[u16Start / sizeof(WCHAR) - 1] != L'\\')
        u16Start -= sizeof(WCHAR);

    UNICODE_STRING usTail;
    usTail.Buffer = pFullPath->Buffer + (u16Start / sizeof(WCHAR));
    usTail.Length = pFullPath->Length - u16Start;
    usTail.MaximumLength = usTail.Length;

    UNICODE_STRING usTarget = RTL_CONSTANT_STRING(L"Animus.dll");
    return RtlEqualUnicodeString(&usTail, &usTarget, TRUE) != FALSE;
}

} // namespace

static ProcessNotify g_oProcessNotify;
ProcessNotify& Process_Notify() { return g_oProcessNotify; }

void ProcessNotify::Record(const AnimusProcessEventOut& rEvent) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    const u32 u32Next = (m_u32Head + 1) % RING_SIZE;
    if (u32Next == m_u32Tail) {
        ++m_u32Overflows;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return;
    }
    m_aRing[m_u32Head] = rEvent;
    m_u32Head = u32Next;

    KeReleaseSpinLock(&m_oLock, oldIrql);
}

u32 ProcessNotify::Drain(AnimusProcessEventOut* pOut, u32 u32Max) {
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

void ProcessNotify::Create_Callback(PEPROCESS /*pProcess*/, HANDLE hProcessId,
                                     PPS_CREATE_NOTIFY_INFO pCreateInfo) {
    AnimusProcessEventOut oEvent = {};
    oEvent.u64Pid = reinterpret_cast<u64>(hProcessId);

    if (pCreateInfo) {
        oEvent.u32Type = ANIMUS_PROC_EVENT_CREATE;
        oEvent.u64ParentPid = reinterpret_cast<u64>(pCreateInfo->ParentProcessId);
    } else {
        oEvent.u32Type = ANIMUS_PROC_EVENT_EXIT;
        // A tracked process exiting leaves a stale entry otherwise -
        // Process_Track() tolerates Untrack() on an entry it never
        // resolved, same as any other Untrack call.
        process::Process_Track().Untrack(oEvent.u64Pid);
    }
    g_oProcessNotify.Record(oEvent);
}

void ProcessNotify::Image_Callback(PUNICODE_STRING pFullImageName, HANDLE hProcessId,
                                    PIMAGE_INFO /*pImageInfo*/) {
    if (hProcessId == nullptr)
        return;   // kernel-mode image load, not a user process

    const u64 u64Pid = reinterpret_cast<u64>(hProcessId);
    if (!process::Process_Track().Is_Tracked_Pid(u64Pid))
        return;   // not a process the TUI cares about watching

    AnimusProcessEventOut oEvent = {};
    oEvent.u64Pid = u64Pid;
    oEvent.u32Type = ANIMUS_PROC_EVENT_IMAGE_LOAD;
    oEvent.bIsAnimusDll = Is_Animus_Dll_Path(pFullImageName) ? 1u : 0u;
    g_oProcessNotify.Record(oEvent);
}

Status ProcessNotify::Init() {
    NTSTATUS eNt = PsSetCreateProcessNotifyRoutineEx(&ProcessNotify::Create_Callback, FALSE);
    if (NT_SUCCESS(eNt)) {
        m_bCreateRegistered = true;
    } else {
        ANIMUS_WARN("PsSetCreateProcessNotifyRoutineEx failed 0x%x", eNt);
    }

    eNt = PsSetLoadImageNotifyRoutine(&ProcessNotify::Image_Callback);
    if (NT_SUCCESS(eNt)) {
        m_bImageRegistered = true;
    } else {
        ANIMUS_WARN("PsSetLoadImageNotifyRoutine failed 0x%x", eNt);
    }

    // Partial registration is still useful (e.g. create/exit tracking
    // without image-load detection) - fail_open, same as everything
    // else in this driver, not an all-or-nothing Init.
    return (m_bCreateRegistered || m_bImageRegistered) ? Status::OK : Status::FAILED;
}

void ProcessNotify::Destroy() {
    if (m_bCreateRegistered) {
        PsSetCreateProcessNotifyRoutineEx(&ProcessNotify::Create_Callback, TRUE);
        m_bCreateRegistered = false;
    }
    if (m_bImageRegistered) {
        PsRemoveLoadImageNotifyRoutine(&ProcessNotify::Image_Callback);
        m_bImageRegistered = false;
    }
}

} // namespace animus::driver
