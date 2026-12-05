// SPDX-License-Identifier: MIT
//
// Maps RSP command payloads to animus::client:: IOCTL calls. Single
// vcpu (0) for now - Hc/Hg/vCont thread switching is not implemented,
// same scoping note as the rest of this stub (see gdb_server.hpp).
#pragma once

#include "../dll/animus_client.hpp"
#include <cstdint>
#include <string>

namespace animus::gdb {

class GdbDispatch {
public:
    // uSocket is only used to poll for an async Ctrl-C while 'c' blocks
    // (see gdb_server.hpp's Poll_Ctrl_C) - never for framing, that stays
    // GdbServer's job.
    std::string Handle(const std::string& rPayload, uintptr_t uSocket);

private:
    struct BpSlot {
        bool bUsed = false;
        u64  u64Address = 0;
    };
    BpSlot m_aSlots[4] = {};

    // Cached from the last Wait_For_Event/Debug_Status, for '?' - a
    // fresh connection has never actually stopped anything, so '?'
    // before any 'c'/'s'/break just reports SIGTRAP with whatever rip
    // GET_TRAP_FRAME currently shows, same as GDB expects on attach.
    // ioctl.hpp's ANIMUS_STOP_REASON_* macros, not core/debug's
    // StopReason enum - that header is ntddk.h-gated, kernel-only, and
    // this stub is pure user-mode.
    bool m_bHaveStop = false;
    u32  m_u32LastReason = ANIMUS_STOP_REASON_NONE;

    std::string Handle_Query_Mark();
    std::string Handle_Read_Regs();
    std::string Handle_Write_Regs();
    std::string Handle_Read_Mem(const std::string& rArgs);
    std::string Handle_Write_Mem(const std::string& rArgs);
    std::string Handle_Insert_Bp(const std::string& rArgs);
    std::string Handle_Remove_Bp(const std::string& rArgs);
    std::string Handle_Step();
    std::string Handle_Continue(uintptr_t uSocket);
    std::string Handle_Q(const std::string& rPayload);
    std::string Stop_Reply();
};

} // namespace animus::gdb
