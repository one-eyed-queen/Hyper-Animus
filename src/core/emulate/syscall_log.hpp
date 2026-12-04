// SPDX-License-Identifier: MIT
//
// syscall trace ring buffer.
//
// Feeds from the EFER.SCE syscall hook (see syscall_emu.hpp): whenever a
// guest thread executes SYSCALL while the hook is active, the #UD handler
// emulates it and records the syscall number + caller RIP here, draining to
// user-mode via IOCTL. Same spinlock-guarded MPSC design as dirty_log.hpp -
// every LP's exit handler is a producer, one IOCTL drain thread consumes.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::emulate {

struct SyscallLogEntry {
    u64 u64SyscallNum;   // guest RAX at the SYSCALL instruction
    u64 u64CallerRip;    // guest RIP of the SYSCALL instruction itself
    u64 u64Pid;          // PsGetProcessId(PsGetCurrentProcess()) at syscall time
    u32 u32CoreId;
    u32 _pad;
};

class SyscallLog {
public:
    static constexpr u32 RING_SIZE = 2048;

    Status Init();
    void   Destroy();

    // Called from VMX-root/SVM-host (under spinlock) to record one syscall.
    void   Record(const SyscallLogEntry& rEntry);

    // Called from PASSIVE_LEVEL to drain up to u32Max entries into pOut.
    u32    Drain(SyscallLogEntry* pOut, u32 u32Max);

    u32    Overflow_Count() const { return m_u32Overflows; }

private:
    SyscallLogEntry* m_pRing        = nullptr;
    volatile u32     m_u32Head      = 0;
    volatile u32     m_u32Tail      = 0;
    volatile u32     m_u32Overflows = 0;
    KSPIN_LOCK       m_oLock        = {};
};

// Singleton - initialized alongside Yggdrasil.
SyscallLog& Syscall_Log();

} // namespace animus::emulate
