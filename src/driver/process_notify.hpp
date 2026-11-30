// SPDX-License-Identifier: MIT
//
// Process create/exit/image-load notifications, for the TUI's
// auto-escalate feature: a tracked process that goes on to load
// Animus.dll itself is a signal the TUI uses to bump that process to
// the FULL policy level without the operator having to notice and do
// it by hand.
//
// Both PsSetCreateProcessNotifyRoutineEx and PsSetLoadImageNotifyRoutine
// callbacks run at PASSIVE_LEVEL (documented WDK behavior) - none of
// the DISPATCH_LEVEL-and-above constraints the exit path lives under
// apply here. Still a fixed-size ring + spinlock though, same shape as
// trace::ExitTrace - no reason to allocate just because we're allowed to.
#pragma once

#include <ntddk.h>
#include "ioctl.hpp"
#include "../shared/types.hpp"
#include "../shared/status.hpp"

namespace animus::driver {

// Reuses AnimusProcessEventOut (ioctl.hpp) directly as the ring's own
// entry type instead of a parallel struct - it's the kernel/user ABI
// struct and this is kernel-only code, nothing stops using it as-is.
class ProcessNotify {
public:
    static constexpr u32 RING_SIZE = ANIMUS_PROCESS_EVENT_MAX;

    // Registers both Ps* notify routines. Safe to call once at driver
    // load; Destroy() must run before unload or the system keeps
    // calling into unloaded driver code on the next process event.
    Status Init();
    void   Destroy();

    u32    Drain(AnimusProcessEventOut* pOut, u32 u32Max);

private:
    void Record(const AnimusProcessEventOut& rEvent);

    // Matches PCREATE_PROCESS_NOTIFY_ROUTINE_EX / PLOAD_IMAGE_NOTIFY_ROUTINE
    // exactly - a static member function has no implicit this, so its
    // address is an ordinary function pointer the Ps* APIs can take.
    static void Create_Callback(PEPROCESS pProcess, HANDLE hProcessId,
                                 PPS_CREATE_NOTIFY_INFO pCreateInfo);
    static void Image_Callback(PUNICODE_STRING pFullImageName, HANDLE hProcessId,
                                PIMAGE_INFO pImageInfo);

    KSPIN_LOCK             m_oLock = {};
    AnimusProcessEventOut  m_aRing[RING_SIZE] = {};
    u32                    m_u32Head = 0;
    u32                    m_u32Tail = 0;
    u32                    m_u32Overflows = 0;
    bool                   m_bCreateRegistered = false;
    bool                   m_bImageRegistered  = false;
};

// Singleton - Init()/Destroy() called from driver.cpp alongside the
// other driver-lifetime callbacks.
ProcessNotify& Process_Notify();

} // namespace animus::driver
