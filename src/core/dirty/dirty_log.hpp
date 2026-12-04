// SPDX-License-Identifier: MIT
//
// Dirty page ring buffer for PML-based dirty logging.
//
// Collects guest-physical addresses from PML buffer flushes into a
// spinlock-guarded MPSC ring: the PML_FULL handler can fire on any LP
// independently (producers = every LP's VM-exit handler, each holding
// m_oLock only for the duration of its own Record() call), while
// consumer = a single user-mode IOCTL drain thread at PASSIVE_LEVEL.
// This is a locked MPSC design, not a lock-free SPSC one - correct as
// implemented, since m_oLock serializes every
// producer against every other producer and against the consumer, but
// worth stating accurately: treating it as lock-free SPSC would be a
// reasoning error for anyone changing this code later (e.g. removing
// the lock on the assumption only one LP ever calls Record()).
//
// The ring is sized to absorb several PML buffer flushes (512 entries each)
// between user-mode drains; overflow increments a counter rather than blocking.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::dirty {

class DirtyLog {
public:
    static constexpr u32 RING_SIZE = 4096;

    Status Init();
    void   Destroy();

    // Called from VMX-root (under spinlock) to record dirty GPAs.
    void   Record(const u64* pGpas, u32 u32Count);

    // Called from PASSIVE_LEVEL to drain up to u32Max GPAs into pOut.
    // Returns the number actually drained.
    u32    Drain(u64* pOut, u32 u32Max);

    u32    Overflow_Count() const { return m_u32Overflows; }
    void   Reset_Overflow_Count() { InterlockedExchange(reinterpret_cast<volatile long*>(&m_u32Overflows), 0); }

private:
    u64*            m_pRing       = nullptr;
    volatile u32    m_u32Head     = 0;   // next write position (producer)
    volatile u32    m_u32Tail     = 0;   // next read position (consumer)
    volatile u32    m_u32Overflows = 0;
    KSPIN_LOCK      m_oLock       = {};
};

} // namespace animus::dirty
