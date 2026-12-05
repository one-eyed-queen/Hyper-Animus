// SPDX-License-Identifier: MIT
#include "dirty_log.hpp"
#include "../../platform/memory/pool.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::dirty {

Status DirtyLog::Init() {
    // Idempotent: Enable_Pml() can be called again after Disable_Pml(), and
    // the ring is deliberately kept allocated across disable (see the call
    // site for the lifetime rationale).
    if (m_pRing) {
        // Reset under the ring lock: a re-enable can happen while another
        // LP's PML_FULL handler is inside Record(). Indices are reset rather
        // than the buffer being freed or reallocated (see the Disable_Pml
        // lifetime rationale), so this is bookkeeping safety, not a UAF.
        KIRQL oldIrql;
        KeAcquireSpinLock(&m_oLock, &oldIrql);
        m_u32Head = 0;
        m_u32Tail = 0;
        m_u32Overflows = 0;
        KeReleaseSpinLock(&m_oLock, oldIrql);
        return Status::OK;
    }
    m_pRing = static_cast<u64*>(mem::Pool_Alloc(RING_SIZE * sizeof(u64)));
    if (!m_pRing)
        return Status::OUT_OF_MEMORY;
    RtlZeroMemory(m_pRing, RING_SIZE * sizeof(u64));
    m_u32Head = 0;
    m_u32Tail = 0;
    m_u32Overflows = 0;
    KeInitializeSpinLock(&m_oLock);
    return Status::OK;
}

void DirtyLog::Destroy() {
    if (m_pRing) {
        mem::Pool_Free(m_pRing);
        m_pRing = nullptr;
    }
}

void DirtyLog::Record(const u64* pGpas, u32 u32Count) {
    // See platform/irql_guard.hpp. Drop this batch - same "lose records"
    // outcome as the ring-full branch below.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("dirty_log: skipping record - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);

    for (u32 i = 0; i < u32Count; ++i) {
        const u32 u32Next = (m_u32Head + 1) % RING_SIZE;
        if (u32Next == m_u32Tail) {
            InterlockedIncrement(reinterpret_cast<volatile long*>(&m_u32Overflows));
            continue;
        }
        m_pRing[m_u32Head] = pGpas[i];
        m_u32Head = u32Next;
    }

    KeReleaseSpinLock(&m_oLock, oldIrql);
}

u32 DirtyLog::Drain(u64* pOut, u32 u32Max) {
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

} // namespace animus::dirty
