// SPDX-License-Identifier: MIT
//
// Maps RSP command payloads to animus::client:: IOCTL calls. Each LP is
// reported as one RSP thread (tid = vcpu index + 1 - RSP reserves tid 0).
// Hg/Hc (m_u32CurThread) and a single-action vCont ("vCont;s:<tid>" /
// "vCont;c:<tid>", optionally with one trailing default action with no
// tid) are supported; an action LIST that steps one thread while
// continuing another in the same vCont packet is not - this stub's
// underlying primitive is Debug_Ctrl's halted-core model (one thread
// resumes or steps at a time while the rest stay parked), not an
// independent per-thread run state machine, so there's nothing under
// this to make concurrent mixed actions mean anything different from
// running them one after another.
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
    // Which vcpu Hg/Hc selected (0-based) - what 'g'/'G'/'m'/'M' and a
    // bare 's'/'c' with no vCont thread-id target. RSP's "all threads"
    // tid (-1) leaves this unchanged; there's no single vcpu to switch to.
    u32  m_u32CurThread = 0;
    // Last core id a stop was actually reported for (Wait_For_Event's
    // u32CoreId) - '?' and the vCont stop reply report this as the
    // "current" thread, which may differ from m_u32CurThread if Hc
    // selected one thread but a different one is what actually stopped
    // (e.g. after a bare 'c' with no vCont thread qualifier).
    u32  m_u32LastStopCore = 0;

    std::string Handle_Query_Mark();
    std::string Handle_Read_Regs();
    std::string Handle_Write_Regs();
    std::string Handle_Read_Mem(const std::string& rArgs);
    std::string Handle_Write_Mem(const std::string& rArgs);
    std::string Handle_Insert_Bp(const std::string& rArgs);
    std::string Handle_Remove_Bp(const std::string& rArgs);
    std::string Handle_Step(u32 u32VcpuIndex);
    std::string Handle_Continue(uintptr_t uSocket, u32 u32VcpuIndex, bool bOneOnly);
    std::string Handle_Q(const std::string& rPayload);
    std::string Handle_H(const std::string& rArgs);
    std::string Handle_T(const std::string& rArgs);
    std::string Handle_V(const std::string& rPayload, uintptr_t uSocket);
    std::string Stop_Reply();
    u32 Lp_Count();
};

} // namespace animus::gdb
