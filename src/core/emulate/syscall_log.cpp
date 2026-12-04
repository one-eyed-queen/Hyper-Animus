// SPDX-License-Identifier: MIT
#include "syscall_log.hpp"
#include "../../platform/memory/pool.hpp"

namespace animus::emulate {

static SyscallLog g_oLog;

SyscallLog& Syscall_Log() { return g_oLog; }

Status SyscallLog::Init() {
    m_pRing = static_cast<SyscallLogEntry*>(
        mem::Pool_Alloc(RING_SIZE * sizeof(SyscallLogEntry)));
    if (!m_pRing)
        return Status::OUT_OF_MEMORY;
    RtlZeroMemory(m_pRing, RING_SIZE * sizeof(SyscallLogEntry));
    m_u32Head = 0;
    m_u32Tail = 0;
    m_u32Overflows = 0;
    KeInitializeSpinLock(&m_oLock);
    return Status::OK;
}

void SyscallLog::Destroy() {
    if (m_pRing) {
        mem::Pool_Free(m_pRing);
        m_pRing = nullptr;
    }
}

void SyscallLog::Record(const SyscallLogEntry& rEntry) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    const u32 u32Next = (m_u32Head + 1) % RING_SIZE;
    if (u32Next == m_u32Tail) {
        // Already under m_oLock - a plain increment is enough (external
        // Interlocked here was redundant noise, not a
        // correctness issue, since nothing else can touch this while the
        // lock is held).
        ++m_u32Overflows;
    } else {
        m_pRing[m_u32Head] = rEntry;
        m_u32Head = u32Next;
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
}

u32 SyscallLog::Drain(SyscallLogEntry* pOut, u32 u32Max) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    u32 u32Drained = 0;
    while (u32Drained < u32Max && m_u32Tail != m_u32Head) {
        pOut[u32Drained++] = m_pRing[m_u32Tail];
        m_u32Tail = (m_u32Tail + 1) % RING_SIZE;
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u32Drained;
}

} // namespace animus::emulate
