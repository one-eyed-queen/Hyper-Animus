// SPDX-License-Identifier: MIT
//
// Per-LP typed log ring with priority dequeue. New producers (LBR
// branch pairs, dirty-page batches, future subsystems) write into this
// ring instead of building their own; existing proven producers
// (exit_trace, syscall_log) keep their own rings and are NOT migrated
// here — that's a separate, carefully-scoped effort.
//
// Design: SPSC (single producer = the exit handler on one LP, single
// consumer = the user-mode drain thread), lock-free, fixed-size.
// Entries are { 32-byte header, variable-size payload }. The header
// carries a kind tag, timestamp, priority, sequence number, and
// payload length. The consumer drains in priority order: HIGH entries
// before NORMAL at the same head position, so a critical LBR snapshot
// won't be dropped while a backlog of normal entries fills the ring.
#pragma once

#include "../../shared/types.hpp"

namespace animus::log {

constexpr u32 RING_SIZE = 4096;   // entries, not bytes
constexpr u32 MAX_PAYLOAD = 256;  // bytes per entry payload

enum class Priority : u8 {
    NORMAL = 0,
    HIGH   = 1,
};

enum class EntryKind : u8 {
    LBR_BRANCH    = 0,   // 16 bytes: from_ip(8) + to_ip(8)
    DIRTY_PAGE    = 1,   // 8 bytes: GPA
    HOOK_TRIGGER  = 2,   // 16 bytes: hook_id(4) + pad(4) + gpa(8)
    CUSTOM        = 255, // opaque payload
};

#pragma pack(push, 1)
struct EntryHeader {
    u64       u64Timestamp;
    u32       u32Seq;
    u16       u16PayloadLen;
    EntryKind eKind;
    Priority  ePrio;
    u32       u32CoreId;
    u32       _pad;
};
#pragma pack(pop)

static_assert(sizeof(EntryHeader) == 24, "EntryHeader must be 24 bytes");

struct RingEntry {
    EntryHeader oHeader;
    u8          aPayload[MAX_PAYLOAD];
};

class Ring {
public:
    void Init(u32 u32CoreId);

    // Producer (exit handler, one LP). Returns false when the ring is
    // full — the caller drops the entry rather than blocking.
    bool Produce(EntryKind eKind, Priority ePrio,
                 const u8* pPayload, u16 u16Len);

    // Consumer (user-mode drain thread). Copies the oldest entry into
    // rOut and advances the read pointer. Returns false when empty.
    bool Consume(RingEntry& rOut);

    u32 Count() const;
    bool Empty() const { return m_u32WritePos == m_u32ReadPos; }

private:
    RingEntry m_aEntries[RING_SIZE] = {};
    volatile u32 m_u32WritePos = 0;
    volatile u32 m_u32ReadPos  = 0;
    u32 m_u32Seq    = 0;
    u32 m_u32CoreId = 0;
};

} // namespace animus::log
