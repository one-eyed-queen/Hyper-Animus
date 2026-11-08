// SPDX-License-Identifier: MIT
//
// optional exit-trace ring: a fixed-size, cheap "what just exited" log for
// the hv debugger. same idea as the exit-trace hooks barevisor,
// HyperPlatform and hyperdbg have; ours is optional - off by default, armed
// per run, drained on demand.
//
// one 40-byte record per exit (up to RING_SIZE buffered): the raw vendor
// reason (not the classified ExitReason - the consumer can classify it),
// guest RIP, guest CR3, faulting PID, the core, and the TSC at exit time.
// enough to answer "why is this guest hammering CPUID?" without a kernel
// debugger attached.
//
// scope: same 0=all / ~0=registry / pid convention as the rest, matched
// against the faulting process (PsGetCurrentProcessId).
//
// concurrency: every LP produces, the IOCTL drain consumes at PASSIVE.
// per-record spinlock, same as the syscall ring. 256 x 40 B ~ 10 KiB
// static, never allocates.

#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::trace {

constexpr u16 ANIMUS_VENDOR_VMX = 1;
constexpr u16 ANIMUS_VENDOR_SVM = 2;

struct ExitTraceEntry {
    u64 u64Tsc;
    u64 u64Rip;
    u64 u64Cr3;
    u64 u64Pid;
    u32 u32CoreId;
    u16 u16Vendor;
    u16 _pad0;
    u32 u32Reason;
    u32 _pad1;
};

struct ExitTraceConfig {
    bool bEnabled       = false;
    u32  _pad           = 0;
    u64  u64TargetPid   = 0;    // 0 = all; ~0 = registry; else pid
};

class ExitTrace {
public:
    static constexpr u32 RING_SIZE = 256;

    // Replace the configuration wholesale. Disabled config drops nothing
    // from the ring; Drain still returns whatever was buffered earlier.
    Status Configure(const ExitTraceConfig& rCfg);
    const ExitTraceConfig& Get_Config() const { return m_oConfig; }
    bool Is_Enabled() const { return m_oConfig.bEnabled; }

    // Record entry points, called at exit-end from both backends.
    void Record_Vmx(u32 u32Reason, u64 u64Rip, u64 u64Cr3);
    void Record_Svm(u64 u64Reason, u64 u64Rip, u64 u64Cr3);

    // Drain up to u32Max entries into pOut. Returns the count written.
    u32 Drain(ExitTraceEntry* pOut, u32 u32Max);

    u64 Total_Records();
    u32 Overflow_Count() const { return m_u32Overflows; }

private:
    ExitTraceConfig m_oConfig   = {};
    KSPIN_LOCK      m_oLock     = {};
    ExitTraceEntry  m_aRing[RING_SIZE] = {};
    u32             m_u32Head   = 0;
    u32             m_u32Tail   = 0;
    u32             m_u32Overflows = 0;
    volatile u64    m_u64Written   = 0;

    bool In_Scope(u64 u64Pid) const;
    void Record(u16 u16Vendor, u32 u32Reason, u64 u64Rip, u64 u64Cr3);
};

// Singleton.
ExitTrace& Exit_Trace();

} // namespace animus::trace
