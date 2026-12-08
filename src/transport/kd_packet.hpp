// SPDX-License-Identifier: MIT
//
// WinDbg KD packet framing. This is the wire format WinDbg speaks over
// `com:pipe,port=\\.\pipe\<name>` — just enough to demux incoming
// manipulation requests (register read/write, memory read/write, bp
// set/clear, continue) and format state-change replies.
//
// Not the full DBGKD protocol — WinDbg's extension ecosystem and
// kernel-level state queries beyond registers/memory/breakpoints are
// out of scope; the transport hub falls back to "unsupported" for
// anything this module doesn't decode.
#pragma once

#include "../shared/types.hpp"
#include <vector>

namespace animus::transport {

constexpr u32 KD_PACKET_LEADER    = 0x30303030;  // "0000"
constexpr u32 KD_CONTROL_LEADER   = 0x69696969;  // "iiii"
constexpr u16 KD_TYPE_STATE_CHANGE = 7;
constexpr u16 KD_TYPE_MANIPULATE   = 2;

#pragma pack(push, 1)
struct KdPacketHeader {
    u32 u32Leader;
    u16 u16Type;
    u16 u16Length;
    u32 u32Id;
    u32 u32Checksum;
};
#pragma pack(pop)

constexpr u32 KD_PACKET_HEADER_SIZE = sizeof(KdPacketHeader);
constexpr u8  KD_PACKET_TRAILING_BYTE = 0xAA;

// Manipulate subtypes we handle
constexpr u32 DBGKD_READ_VIRTUAL_MEMORY     = 0x00003130;
constexpr u32 DBGKD_WRITE_VIRTUAL_MEMORY    = 0x00003131;
constexpr u32 DBGKD_GET_CONTEXT             = 0x00003132;
constexpr u32 DBGKD_SET_CONTEXT             = 0x00003133;
constexpr u32 DBGKD_WRITE_BREAKPOINT        = 0x00003134;
constexpr u32 DBGKD_RESTORE_BREAKPOINT      = 0x00003135;
constexpr u32 DBGKD_CONTINUE                = 0x00003136;
constexpr u32 DBGKD_CONTINUE2               = 0x0000313C;

// Decode result
enum class KdAction : u8 {
    NONE,
    READ_MEM,
    WRITE_MEM,
    GET_REGS,
    SET_REGS,
    SET_BP,
    CLEAR_BP,
    CONTINUE,
    UNSUPPORTED,
};

struct KdRequest {
    KdAction eAction = KdAction::NONE;
    u64      u64Address = 0;
    u32      u32Length = 0;
    u32      u32Id = 0;        // packet id for reply correlation
    std::vector<u8> oData;     // payload for writes
};

// Parse a complete KD packet (header + body + trailing byte) from a raw
// byte buffer. Returns true and fills rReq if a valid manipulate packet
// was decoded; returns false for control packets, broken framing, or
// unknown manipulate subtypes (which the caller ACKs with "unsupported").
bool Kd_Decode_Packet(const u8* pBuf, u32 u32Len, KdRequest& rReq);

// Format a state-change packet (what WinDbg receives on a stop event).
// Returns the complete wire bytes including header and trailing byte.
std::vector<u8> Kd_Format_State_Change(u64 u64Rip, u32 u32PacketId);

// Format a manipulate reply (the response to a successfully decoded
// request). eAction matches the original request; oData is the reply
// payload (register blob for GET_REGS, memory bytes for READ_MEM,
// empty for CONTINUE/SET_BP/etc).
std::vector<u8> Kd_Format_Reply(KdAction eAction, u32 u32PacketId,
                                const u8* pData, u32 u32DataLen);

// Format a KD ACK (control packet) for a given packet id.
std::vector<u8> Kd_Format_Ack(u32 u32PacketId);

} // namespace animus::transport
