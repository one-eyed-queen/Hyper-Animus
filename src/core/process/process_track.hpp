// SPDX-License-Identifier: MIT
//
// process finder: PID <-> guest CR3.
//
// a bunch of features (process-scoped cpuid override, per-process syscall
// tagging, later per-process memory views) need to answer "is the code on
// this LP right now part of process X". at exit we only have CR3, no PID,
// so we learn PID->CR3 by watching: register a PID, and the next exit that
// happens while that process is current (PsGetProcessId(PsGetCurrentProcess),
// the active APC-state process - which isn't the owning process during a
// KeStackAttachProcess, and CR3 follows the active one) we grab its CR3.
// after that every exit matches on CR3 alone, no more Ps* calls.
//
// this is a thin Type-2 hv - the exit handler runs in the same OS whose
// processes it tracks, so calling Ps* from it is the same thing device.cpp
// does at PASSIVE, just also from the DISPATCH exit path. Observe() is a
// cheap no-op once theres nothing left to resolve.
//
// generic on purpose: no handshake, no hardcoded ids, no magic numbers.
// the IOCTL caller supplies the PID and override data, we just do PID<->CR3.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::process {

static constexpr u32 MAX_TRACKED = 16;

struct TrackedProcess {
    u64  u64Pid;
    u64  u64Cr3;      // 0 = unresolved
    bool bResolved;
};

class ProcessTrack {
public:
    Status Init();
    void   Destroy();

    // Start watching a process by PID. Its CR3 is unresolved until a VM
    // exit happens to observe it running (see Observe_Current below).
    Status Track(u64 u64Pid);
    Status Untrack(u64 u64Pid);

    // Called from a VM-exit hot path (DISPATCH_LEVEL) at a low-frequency
    // point (e.g. the CPUID handler, once per CPUID exit): if any tracked
    // PID is still unresolved, checks whether the current process matches
    // one and records its CR3. Early-outs with no Ps* call when every
    // tracked entry already has a CR3.
    void   Observe_Current(u64 u64CurrentCr3);

    // DISPATCH_LEVEL-safe: is u64Cr3 one of our resolved tracked
    // processes? Writes the matching PID to *pOutPid if non-null.
    bool   Is_Tracked_Cr3(u64 u64Cr3, u64* pOutPid = nullptr) const;

    // DISPATCH_LEVEL-safe: is u64Pid in the tracked set (resolved or not)?
    // Used to scope caller-supplied multi-target features to the exact set
    // registered via PROCESS_TRACK.
    bool   Is_Tracked_Pid(u64 u64Pid) const;

    // Snapshot the tracked set. Writes at most u32Max entries; each entry
    // carries the PID, the resolved CR3 (0 while unresolved) and a resolved
    // flag. Returns the number of entries written.
    u32    List(TrackedProcess* pOut, u32 u32Max) const;

private:
    struct Entry {
        u64  u64Pid;
        u64  u64Cr3;       // 0 = unresolved
        bool bActive;
    };

    Entry        m_aEntries[MAX_TRACKED] = {};
    volatile u32 m_u32UnresolvedCount    = 0;
    mutable KSPIN_LOCK m_oLock = {};
};

// Singleton - initialized alongside Yggdrasil.
ProcessTrack& Process_Track();

} // namespace animus::process
