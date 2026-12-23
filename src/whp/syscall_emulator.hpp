// SPDX-License-Identifier: MIT
//
// Syscall interception and emulation for the WHP guest.
//
// A hypervisor can trap a guest's syscall entry and do one of four things with
// it, selectable per call - the same machinery serves a debugger, a monitor and
// a redirector, and the difference is only which policy is selected:
//
//   PASS      advance RIP past the instruction, let the guest kernel run it
//   NOTIFY    run the callback, then PASS
//   REDIRECT  the callback supplies the return value; the guest kernel never runs
//   SUPPRESS  drop the call and set a chosen return value
//
// The transparency consequence: the real LSTAR/STAR are retained so a read
// interception can hand back the guest's own value - a guest that reads LSTAR
// and gets something other than it wrote has learned something.
#pragma once

#include "../shared/types.hpp"
#include "syscall_abi.hpp"
#include "whp_result.hpp"

#include <vector>

namespace animus::whp {

struct WhpVcpu;  // defined in whp_vcpu.hpp; embeds a SyscallState

enum class SyscallMode {
    PASS = 0,   // let the guest kernel handle it
    NOTIFY,     // callback, then PASS
    REDIRECT,   // the callback's return value is the result
    SUPPRESS,   // skip it; use the configured return value
};

enum class SyscallSource {
    SYSCALL = 0,   // the SYSCALL instruction
    SYSENTER,      // the SYSENTER instruction
    INT2E,         // the legacy int 0x2E gate
    SYSCALL32,     // a 32-bit compat-mode call
};

using SyscallRet = s64;  // sign-extended per the ABI

// The per-call context handed to every handler. Passed by pointer so a handler
// can modify arguments and have the change visible to a later handler and to
// the guest.
struct SyscallCtx {
    u64 u64Number = 0;
    u64 au64Args[SYSCALL_MAX_ARGS] = {};
    SyscallRet* pResult = nullptr;   // where a REDIRECT writes
    SyscallSource eSource = SyscallSource::SYSCALL;
    u64 u64EntryRip = 0;
    u64 u64UserRip = 0;
    u32 u32Cpu = 0;
    WhpVcpu* pVcpu = nullptr;
    void* pPrivate = nullptr;        // handler scratch
};

// A handler. Return OK to continue the chain; set ctx.pResult and return
// SYSCALL_HANDLED to stop it and take over.
using SyscallHandler = Result (*)(SyscallCtx* pCtx);

struct SyscallEntry {
    u64 u64Number = 0;
    SyscallMode eMode = SyscallMode::PASS;
    SyscallHandler pfnHandler = nullptr;
    void* pData = nullptr;
    SyscallRet iSuppressValue = 0;
};

// Per-vCPU syscall state. Lives in the vCPU because the interception target is
// a per-CPU register and two vCPUs legitimately want different policies.
struct SyscallState {
    bool bActive = false;
    u64 u64OriginalLstar = 0;
    u64 u64OriginalStar = 0;
    u64 u64TrampolineRip = 0;
    SyscallMode eDefaultMode = SyscallMode::PASS;

    std::vector<SyscallEntry> vEntries;

    u64 u64CountPass = 0;
    u64 u64CountNotify = 0;
    u64 u64CountRedirect = 0;
    u64 u64CountSuppress = 0;
    u64 u64CountUnknown = 0;

    SyscallAbi eAbi = SyscallAbi::UNKNOWN;
};

// --- Lifecycle -------------------------------------------------------------
Result Syscall_Init(WhpVcpu& oVcpu, u64 u64TrampolineRip, SyscallAbi eAbi);
Result Syscall_Fini(WhpVcpu& oVcpu);

// --- Policy ----------------------------------------------------------------
Result Syscall_Register(WhpVcpu& oVcpu, u64 u64Number, SyscallMode eMode,
                        SyscallHandler pfnHandler, void* pData);
Result Syscall_Unregister(WhpVcpu& oVcpu, u64 u64Number);
Result Syscall_Set_Suppress_Value(WhpVcpu& oVcpu, u64 u64Number, SyscallRet iValue);

// --- Entry point -----------------------------------------------------------
// OK = passed to the guest (RIP advanced); SYSCALL_HANDLED = serviced here
// (result in *pResult); anything else = guest state unusable.
Result Syscall_Dispatch(WhpVcpu& oVcpu, SyscallSource eSource, SyscallRet* pResult);

// Decode the length of the syscall-entry instruction at rip in the guest.
u32 Syscall_Instruction_Length(WhpVcpu& oVcpu, u64 u64Rip);

// Pure decode of an entry instruction from up to 8 fetched bytes. Returns the
// length, or 0 if the bytes are not one of the recognised forms (the caller
// treats 0 as "cannot resume safely" rather than "assume 2"). Split out so it
// can be unit-tested without a guest.
u32 Syscall_Decode_Entry_Length(const u8* pBytes, u32 u32Len);

} // namespace animus::whp
