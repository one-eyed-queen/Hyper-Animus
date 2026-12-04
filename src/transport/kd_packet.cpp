// SPDX-License-Identifier: MIT
#include "kd_packet.hpp"
#include <cstring>

namespace animus::transport {

namespace {

u32 Kd_Checksum(const u8* pData, u32 u32Len) {
    u32 u32Sum = 0;
    for (u32 i = 0; i < u32Len; ++i) u32Sum += pData[i];
    return u32Sum;
}

void Write_Header(std::vector<u8>& rOut, u16 u16Type, u32 u32Id,
                  const u8* pBody, u32 u32BodyLen) {
    KdPacketHeader oH = {};
    oH.u32Leader  = KD_PACKET_LEADER;
    oH.u16Type    = u16Type;
    oH.u16Length  = static_cast<u16>(u32BodyLen);
    oH.u32Id      = u32Id;
    oH.u32Checksum = Kd_Checksum(pBody, u32BodyLen);

    const size_t uOff = rOut.size();
    rOut.resize(uOff + KD_PACKET_HEADER_SIZE + u32BodyLen + 1);
    memcpy(rOut.data() + uOff, &oH, KD_PACKET_HEADER_SIZE);
    if (u32BodyLen > 0)
        memcpy(rOut.data() + uOff + KD_PACKET_HEADER_SIZE, pBody, u32BodyLen);
    rOut[uOff + KD_PACKET_HEADER_SIZE + u32BodyLen] = KD_PACKET_TRAILING_BYTE;
}

} // namespace

bool Kd_Decode_Packet(const u8* pBuf, u32 u32Len, KdRequest& rReq) {
    if (u32Len < KD_PACKET_HEADER_SIZE + 1) return false;
    const auto* pH = reinterpret_cast<const KdPacketHeader*>(pBuf);

    if (pH->u32Leader == KD_CONTROL_LEADER) return false;
    if (pH->u32Leader != KD_PACKET_LEADER) return false;
    if (pH->u16Type != KD_TYPE_MANIPULATE) return false;

    const u32 u32BodyLen = pH->u16Length;
    if (KD_PACKET_HEADER_SIZE + u32BodyLen + 1 > u32Len) return false;

    const u8* pBody = pBuf + KD_PACKET_HEADER_SIZE;
    if (u32BodyLen < 4) return false;

    rReq.u32Id = pH->u32Id;
    const u32 u32Api = *reinterpret_cast<const u32*>(pBody);

    switch (u32Api) {
    case DBGKD_READ_VIRTUAL_MEMORY:
        rReq.eAction = KdAction::READ_MEM;
        if (u32BodyLen >= 16) {
            rReq.u64Address = *reinterpret_cast<const u64*>(pBody + 4);
            rReq.u32Length  = *reinterpret_cast<const u32*>(pBody + 12);
        }
        return true;

    case DBGKD_WRITE_VIRTUAL_MEMORY:
        rReq.eAction = KdAction::WRITE_MEM;
        if (u32BodyLen >= 16) {
            rReq.u64Address = *reinterpret_cast<const u64*>(pBody + 4);
            rReq.u32Length  = *reinterpret_cast<const u32*>(pBody + 12);
            const u32 u32DataOff = 16;
            if (u32BodyLen > u32DataOff) {
                rReq.oData.assign(pBody + u32DataOff, pBody + u32BodyLen);
            }
        }
        return true;

    case DBGKD_GET_CONTEXT:
        rReq.eAction = KdAction::GET_REGS;
        return true;

    case DBGKD_SET_CONTEXT:
        rReq.eAction = KdAction::SET_REGS;
        if (u32BodyLen > 4)
            rReq.oData.assign(pBody + 4, pBody + u32BodyLen);
        return true;

    case DBGKD_WRITE_BREAKPOINT:
        rReq.eAction = KdAction::SET_BP;
        if (u32BodyLen >= 12) {
            rReq.u64Address = *reinterpret_cast<const u64*>(pBody + 4);
        }
        return true;

    case DBGKD_RESTORE_BREAKPOINT:
        rReq.eAction = KdAction::CLEAR_BP;
        if (u32BodyLen >= 8) {
            rReq.u32Length = *reinterpret_cast<const u32*>(pBody + 4); // bp handle
        }
        return true;

    case DBGKD_CONTINUE:
    case DBGKD_CONTINUE2:
        rReq.eAction = KdAction::CONTINUE;
        return true;

    default:
        rReq.eAction = KdAction::UNSUPPORTED;
        return true;
    }
}

std::vector<u8> Kd_Format_State_Change(u64 u64Rip, u32 u32PacketId) {
    // Minimal state-change body: API number + exception record stub
    u8 aBody[64] = {};
    const u32 u32Api = 0x00003030; // DbgKdExceptionStateChange
    memcpy(aBody, &u32Api, 4);
    // Exception address at offset 16 in the body
    memcpy(aBody + 16, &u64Rip, 8);

    std::vector<u8> oOut;
    Write_Header(oOut, KD_TYPE_STATE_CHANGE, u32PacketId, aBody, sizeof(aBody));
    return oOut;
}

std::vector<u8> Kd_Format_Reply(KdAction eAction, u32 u32PacketId,
                                const u8* pData, u32 u32DataLen) {
    // Reply body: 4 bytes API + 4 bytes status (STATUS_SUCCESS=0) + data
    std::vector<u8> oBody(8 + u32DataLen, 0);
    // Echo the API number back (the caller doesn't pass it, derive from action)
    u32 u32Api = 0;
    switch (eAction) {
    case KdAction::READ_MEM:  u32Api = DBGKD_READ_VIRTUAL_MEMORY; break;
    case KdAction::WRITE_MEM: u32Api = DBGKD_WRITE_VIRTUAL_MEMORY; break;
    case KdAction::GET_REGS:  u32Api = DBGKD_GET_CONTEXT; break;
    case KdAction::SET_REGS:  u32Api = DBGKD_SET_CONTEXT; break;
    case KdAction::SET_BP:    u32Api = DBGKD_WRITE_BREAKPOINT; break;
    case KdAction::CLEAR_BP:  u32Api = DBGKD_RESTORE_BREAKPOINT; break;
    case KdAction::CONTINUE:  u32Api = DBGKD_CONTINUE; break;
    default: break;
    }
    memcpy(oBody.data(), &u32Api, 4);
    if (u32DataLen > 0 && pData)
        memcpy(oBody.data() + 8, pData, u32DataLen);

    std::vector<u8> oOut;
    Write_Header(oOut, KD_TYPE_MANIPULATE, u32PacketId, oBody.data(),
                 static_cast<u32>(oBody.size()));
    return oOut;
}

std::vector<u8> Kd_Format_Ack(u32 u32PacketId) {
    std::vector<u8> oOut;
    KdPacketHeader oH = {};
    oH.u32Leader = KD_CONTROL_LEADER;
    oH.u16Type   = 4; // PACKET_TYPE_KD_ACKNOWLEDGE
    oH.u16Length = 0;
    oH.u32Id     = u32PacketId;
    oH.u32Checksum = 0;
    oOut.resize(KD_PACKET_HEADER_SIZE);
    memcpy(oOut.data(), &oH, KD_PACKET_HEADER_SIZE);
    return oOut;
}

} // namespace animus::transport
