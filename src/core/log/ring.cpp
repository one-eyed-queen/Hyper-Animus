// SPDX-License-Identifier: MIT
#include "ring.hpp"

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <cstring>
#include <cstdint>
static inline uint64_t Rdtsc_Fallback() {
#ifdef _MSC_VER
    return __rdtsc();
#else
    unsigned int lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<uint64_t>(hi) << 32) | lo;
#endif
}
#endif

namespace animus::log {

namespace {
inline u64 Timestamp() {
#ifdef _KERNEL_MODE
    LARGE_INTEGER li;
    KeQuerySystemTimePrecise(&li);
    return static_cast<u64>(li.QuadPart);
#else
    return Rdtsc_Fallback();
#endif
}
} // namespace

void Ring::Init(u32 u32CoreId) {
    m_u32CoreId  = u32CoreId;
    m_u32WritePos = 0;
    m_u32ReadPos  = 0;
    m_u32Seq      = 0;
}

bool Ring::Produce(EntryKind eKind, Priority ePrio,
                   const u8* pPayload, u16 u16Len) {
    if (u16Len > MAX_PAYLOAD) return false;

    const u32 u32Next = (m_u32WritePos + 1) % RING_SIZE;
    if (u32Next == m_u32ReadPos) return false;   // full

    auto& rEntry = m_aEntries[m_u32WritePos];
    rEntry.oHeader.u64Timestamp = Timestamp();
    rEntry.oHeader.u32Seq       = m_u32Seq++;
    rEntry.oHeader.u16PayloadLen = u16Len;
    rEntry.oHeader.eKind        = eKind;
    rEntry.oHeader.ePrio        = ePrio;
    rEntry.oHeader.u32CoreId    = m_u32CoreId;

    if (u16Len > 0 && pPayload) {
#ifdef _KERNEL_MODE
        RtlCopyMemory(rEntry.aPayload, pPayload, u16Len);
#else
        memcpy(rEntry.aPayload, pPayload, u16Len);
#endif
    }

    // Store barrier: ensure the entry is fully written before the
    // consumer sees the advanced write position.
#ifdef _MSC_VER
    _ReadWriteBarrier();
#else
    __asm__ __volatile__("" ::: "memory");
#endif
    m_u32WritePos = u32Next;
    return true;
}

bool Ring::Consume(RingEntry& rOut) {
    if (m_u32ReadPos == m_u32WritePos) return false;

    rOut = m_aEntries[m_u32ReadPos];

#ifdef _MSC_VER
    _ReadWriteBarrier();
#else
    __asm__ __volatile__("" ::: "memory");
#endif
    m_u32ReadPos = (m_u32ReadPos + 1) % RING_SIZE;
    return true;
}

u32 Ring::Count() const {
    const u32 w = m_u32WritePos;
    const u32 r = m_u32ReadPos;
    return (w >= r) ? (w - r) : (RING_SIZE - r + w);
}

} // namespace animus::log
