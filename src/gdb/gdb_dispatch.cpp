// SPDX-License-Identifier: MIT
#include "gdb_dispatch.hpp"
#include "gdb_server.hpp"
#include "gdb_target_xml.hpp"
#include "../core/debug/ktrap_frame.hpp"
#include <cstdlib>
#include <vector>

namespace animus::gdb {

namespace {

std::string Hex_Encode(const u8* pData, u32 u32Len) {
    static const char aHex[] = "0123456789abcdef";
    std::string oOut;
    oOut.reserve(static_cast<size_t>(u32Len) * 2);
    for (u32 i = 0; i < u32Len; ++i) {
        oOut.push_back(aHex[pData[i] >> 4]);
        oOut.push_back(aHex[pData[i] & 0xF]);
    }
    return oOut;
}

int Nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool Hex_Decode(const std::string& rHex, std::vector<u8>& rOut) {
    if (rHex.size() % 2 != 0) return false;
    rOut.resize(rHex.size() / 2);
    for (size_t i = 0; i < rOut.size(); ++i) {
        const int hi = Nibble(rHex[i * 2]), lo = Nibble(rHex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        rOut[i] = static_cast<u8>((hi << 4) | lo);
    }
    return true;
}

template <typename T>
void Push_Le(std::string& rOut, T oValue) {
    rOut += Hex_Encode(reinterpret_cast<const u8*>(&oValue), sizeof(T));
}

// 'x' bytes are RSP's own "register value not available" convention -
// used below for r12-r15, not a zero fabricated to look like a real one.
void Push_Unavailable(std::string& rOut, u32 u32Bytes) {
    rOut.append(static_cast<size_t>(u32Bytes) * 2, 'x');
}

u64 Parse_Hex_U64(const std::string& rHex) {
    return strtoull(rHex.c_str(), nullptr, 16);
}

// DR7 length encoding (see ioctl.hpp's ANIMUS_BP_LEN_* comment) - not
// sequential: 0/1/2/3 = 1/2/8/4 bytes.
u32 Map_Watch_Len(u64 u64ByteLen) {
    switch (u64ByteLen) {
    case 1:  return ANIMUS_BP_LEN_1;
    case 2:  return ANIMUS_BP_LEN_2;
    case 4:  return ANIMUS_BP_LEN_4;
    case 8:  return ANIMUS_BP_LEN_8;
    default: return ANIMUS_BP_LEN_1;
    }
}

} // namespace

std::string GdbDispatch::Handle(const std::string& rPayload, uintptr_t uSocket) {
    if (rPayload.empty()) return "";
    switch (rPayload[0]) {
    case '?': return Handle_Query_Mark();
    case 'g': return Handle_Read_Regs();
    case 'G': return Handle_Write_Regs();
    case 'm': return Handle_Read_Mem(rPayload.substr(1));
    case 'M': return Handle_Write_Mem(rPayload.substr(1));
    case 'Z': return Handle_Insert_Bp(rPayload.substr(1));
    case 'z': return Handle_Remove_Bp(rPayload.substr(1));
    case 's': return Handle_Step();
    case 'c': return Handle_Continue(uSocket);
    case 'q': return Handle_Q(rPayload);
    default:  return "";   // empty reply = "unsupported", not an error code
    }
}

std::string GdbDispatch::Handle_Query_Mark() {
    if (!m_bHaveStop) return "S05";   // never stopped yet - report SIGTRAP generically
    return Stop_Reply();
}

std::string GdbDispatch::Handle_Read_Regs() {
    u8 aBuf[ANIMUS_TRAP_FRAME_SIZE] = {};
    if (animus::client::Get_Trap_Frame(0, aBuf) != animus::client::Result::OK)
        return "E01";
    const auto& f = *reinterpret_cast<const debug::KtrapFrame*>(aBuf);

    // Order must match gdb_target_xml.hpp exactly.
    std::string oOut;
    Push_Le(oOut, f.Rax); Push_Le(oOut, f.Rbx); Push_Le(oOut, f.Rcx); Push_Le(oOut, f.Rdx);
    Push_Le(oOut, f.Rsi); Push_Le(oOut, f.Rdi); Push_Le(oOut, f.Rbp); Push_Le(oOut, f.Rsp);
    Push_Le(oOut, f.R8);  Push_Le(oOut, f.R9);  Push_Le(oOut, f.R10); Push_Le(oOut, f.R11);
    // KTRAP_FRAME has no r12-r15 slots (matches real Windows KTRAP_FRAME -
    // those are callee-saved and not part of a plain trap frame), even
    // though the VM-exit's GuestRegs captured them. Report unavailable
    // rather than guessing.
    Push_Unavailable(oOut, 8); Push_Unavailable(oOut, 8);
    Push_Unavailable(oOut, 8); Push_Unavailable(oOut, 8);
    Push_Le(oOut, f.Rip);
    Push_Le(oOut, f.EFlags);
    const u32 u32Cs = f.SegCs, u32Ss = f.SegSs, u32Ds = f.SegDs;
    const u32 u32Es = f.SegEs, u32Fs = f.SegFs, u32Gs = f.SegGs;
    Push_Le(oOut, u32Cs); Push_Le(oOut, u32Ss); Push_Le(oOut, u32Ds);
    Push_Le(oOut, u32Es); Push_Le(oOut, u32Fs); Push_Le(oOut, u32Gs);
    return oOut;
}

std::string GdbDispatch::Handle_Write_Regs() {
    // No register-write IOCTL exists yet (GET_TRAP_FRAME is read-only).
    // Reporting success here would make GDB believe a register edit
    // landed when nothing happened guest-side.
    return "E01";
}

std::string GdbDispatch::Handle_Read_Mem(const std::string& rArgs) {
    const size_t uComma = rArgs.find(',');
    if (uComma == std::string::npos) return "E01";
    const u64 u64Addr = Parse_Hex_U64(rArgs.substr(0, uComma));
    const u64 u64Len  = Parse_Hex_U64(rArgs.substr(uComma + 1));
    // AnimusReadGuestVirtOut::aData cap - reject rather than loop/chunk;
    // GDB re-requests in smaller pieces on its own once PacketSize caps
    // what it asks for.
    if (u64Len == 0 || u64Len > 4096) return "E01";

    AnimusReadGuestVirtOut oOut = {};
    if (animus::client::Read_Guest_Virt(0, u64Addr, static_cast<u32>(u64Len), oOut) !=
        animus::client::Result::OK)
        return "E01";
    return Hex_Encode(oOut.aData, oOut.u32BytesRead);
}

std::string GdbDispatch::Handle_Write_Mem(const std::string& rArgs) {
    const size_t uComma = rArgs.find(',');
    const size_t uColon = rArgs.find(':');
    if (uComma == std::string::npos || uColon == std::string::npos || uColon < uComma)
        return "E01";
    const u64 u64Addr = Parse_Hex_U64(rArgs.substr(0, uComma));
    const u64 u64Len  = Parse_Hex_U64(rArgs.substr(uComma + 1, uColon - uComma - 1));
    if (u64Len == 0 || u64Len > 4096) return "E01";

    std::vector<u8> oData;
    if (!Hex_Decode(rArgs.substr(uColon + 1), oData) || oData.size() != u64Len)
        return "E01";

    if (animus::client::Write_Guest_Virt(0, u64Addr, oData.data(), static_cast<u32>(u64Len)) !=
        animus::client::Result::OK)
        return "E01";
    return "OK";
}

std::string GdbDispatch::Handle_Insert_Bp(const std::string& rArgs) {
    // "<type>,<addr>,<kind>" - the Z was already stripped by Handle().
    const size_t uP1 = rArgs.find(',');
    const size_t uP2 = (uP1 == std::string::npos) ? std::string::npos : rArgs.find(',', uP1 + 1);
    if (uP1 == std::string::npos || uP2 == std::string::npos) return "E01";
    const int iType    = static_cast<int>(Parse_Hex_U64(rArgs.substr(0, uP1)));
    const u64 u64Addr  = Parse_Hex_U64(rArgs.substr(uP1 + 1, uP2 - uP1 - 1));
    const u64 u64Kind  = Parse_Hex_U64(rArgs.substr(uP2 + 1));

    u32 u32Cond, u32Len;
    switch (iType) {
    // 0 = software, 1 = hardware breakpoint - there's no INT3-patching
    // path here, both map onto the same hw breakpoint slot mechanism;
    // GDB doesn't care which real mechanism implements its "software"
    // type as long as it's hit reliably.
    case 0: case 1: u32Cond = ANIMUS_BP_EXEC;  u32Len = ANIMUS_BP_LEN_1; break;
    case 2:         u32Cond = ANIMUS_BP_WRITE; u32Len = Map_Watch_Len(u64Kind); break;
    // 3 = read-only watchpoint. x86 DR7 has no pure-read condition
    // (EXEC/WRITE/IO/RW only) - report unsupported rather than silently
    // using RW and catching writes the caller never asked for.
    case 3:         return "";
    case 4:         u32Cond = ANIMUS_BP_RW;    u32Len = Map_Watch_Len(u64Kind); break;
    default:        return "";
    }

    int iSlot = -1;
    for (int i = 0; i < 4; ++i) {
        if (!m_aSlots[i].bUsed) { iSlot = i; break; }
    }
    if (iSlot < 0) return "E01";   // all 4 DR slots already taken

    if (animus::client::Set_Hw_Bp(static_cast<u32>(iSlot), u32Cond, u32Len, 0, u64Addr, nullptr) !=
        animus::client::Result::OK)
        return "E01";
    m_aSlots[iSlot] = { true, u64Addr };
    return "OK";
}

std::string GdbDispatch::Handle_Remove_Bp(const std::string& rArgs) {
    const size_t uP1 = rArgs.find(',');
    const size_t uP2 = (uP1 == std::string::npos) ? std::string::npos : rArgs.find(',', uP1 + 1);
    if (uP1 == std::string::npos || uP2 == std::string::npos) return "E01";
    const u64 u64Addr = Parse_Hex_U64(rArgs.substr(uP1 + 1, uP2 - uP1 - 1));

    for (int i = 0; i < 4; ++i) {
        if (m_aSlots[i].bUsed && m_aSlots[i].u64Address == u64Addr) {
            animus::client::Clear_Hw_Bp(static_cast<u32>(i), 0);
            m_aSlots[i] = {};
            return "OK";
        }
    }
    return "E01";   // not one of ours
}

std::string GdbDispatch::Handle_Step() {
    // Single_Step's own IOCTL precondition is "this vcpu is already
    // halted" - let that failure surface rather than duplicating the
    // check here too.
    if (animus::client::Single_Step(0) != animus::client::Result::OK)
        return "E01";

    AnimusWaitEventOut oEvt = {};
    // Bounded well under the driver's own 30s HALT_TIMEOUT_100NS
    // failsafe - we'd rather hand GDB a timeout error than block it
    // that long on one 's'.
    if (animus::client::Wait_For_Event(5000, oEvt) != animus::client::Result::OK)
        return "E01";
    if (oEvt.u32TimedOut) return "E01";

    m_bHaveStop = true;
    m_u32LastReason = oEvt.u32Reason;
    return Stop_Reply();
}

std::string GdbDispatch::Handle_Continue(uintptr_t uSocket) {
    if (animus::client::Debug_Continue() != animus::client::Result::OK)
        return "E01";

    // Short polling ticks, not one Wait_For_Event(0) - see gdb_server.hpp:
    // this is the only place a Ctrl-C arriving mid-'c' can be noticed,
    // since there's no second reader thread watching the socket.
    for (;;) {
        if (Poll_Ctrl_C(uSocket))
            animus::client::Debug_Break();

        AnimusWaitEventOut oEvt = {};
        if (animus::client::Wait_For_Event(250, oEvt) != animus::client::Result::OK)
            return "E01";
        if (oEvt.u32TimedOut) continue;

        m_bHaveStop = true;
        m_u32LastReason = oEvt.u32Reason;
        return Stop_Reply();
    }
}

std::string GdbDispatch::Handle_Q(const std::string& rPayload) {
    if (rPayload.rfind("qSupported", 0) == 0)
        // Conservative PacketSize: Read/Write_Guest_Virt caps at 4096
        // raw bytes and hex-encoding doubles that, so keep GDB's
        // requests well under what a single `m`/`M` can actually carry.
        return "qXfer:features:read+;PacketSize=1000";

    static const std::string kXferPrefix = "qXfer:features:read:target.xml:";
    if (rPayload.rfind(kXferPrefix, 0) == 0) {
        const std::string oArgs = rPayload.substr(kXferPrefix.size());
        const size_t uComma = oArgs.find(',');
        if (uComma == std::string::npos) return "E01";
        const u64 u64Offset = Parse_Hex_U64(oArgs.substr(0, uComma));
        const u64 u64Length = Parse_Hex_U64(oArgs.substr(uComma + 1));

        const std::string oXml = TARGET_XML;
        if (u64Offset >= oXml.size()) return "l";
        const size_t uAvail = oXml.size() - static_cast<size_t>(u64Offset);
        const size_t uTake  = (uAvail < u64Length) ? uAvail : static_cast<size_t>(u64Length);
        const bool bMore = (u64Offset + uTake) < oXml.size();
        return (bMore ? "m" : "l") + oXml.substr(static_cast<size_t>(u64Offset), uTake);
    }

    return "";   // unrecognized q - empty reply means "unsupported"
}

std::string GdbDispatch::Stop_Reply() {
    // Always SIGTRAP - we don't yet distinguish breakpoint-hit from
    // single-step from manual-break at the RSP signal level (that wants
    // a `T05 <regnum>:<value>;...` reply with rip/sp pre-filled; future
    // work). Plain `S05` is valid RSP and every frontend treats it as
    // "stopped, go ask for state" regardless.
    return "S05";
}

} // namespace animus::gdb
