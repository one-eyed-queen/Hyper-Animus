// SPDX-License-Identifier: MIT
//
// Syscall interception: arming, policy lookup, and dispatch.
#include "syscall_emulator.hpp"
#include "whp_vcpu.hpp"
#include "whp_log.hpp"

namespace animus::whp {
namespace {

SyscallEntry* Find_Entry(SyscallState& oState, u64 u64Number) {
    for (SyscallEntry& oEntry : oState.vEntries) {
        if (oEntry.u64Number == u64Number) {
            return &oEntry;
        }
    }
    return nullptr;
}

} // namespace

Result Syscall_Init(WhpVcpu& oVcpu, u64 u64TrampolineRip, SyscallAbi eAbi) {
    if (u64TrampolineRip == 0) {
        return Result::INVALID;
    }
    SyscallState& oState = oVcpu.oSyscall;

    // Capture the guest's real LSTAR and STAR before arming: these are what a
    // read interception has to hand back, and "the hypervisor redacted an MSR
    // read" is a louder signal than the interception it conceals.
    oState.u64OriginalLstar = oVcpu.u64Lstar;
    oState.u64OriginalStar = oVcpu.u64Star;
    oState.u64TrampolineRip = u64TrampolineRip;
    oState.eDefaultMode = SyscallMode::PASS;

    const bool bLongMode = (oVcpu.u64Efer & (1ull << 8)) != 0;  // EFER.LMA
    oState.eAbi = (eAbi != SyscallAbi::UNKNOWN)
                      ? eAbi
                      : Abi_Guess(oState.u64OriginalLstar, oVcpu.au64SegBase[SEG_GS], bLongMode);

    if (oState.eAbi == SyscallAbi::UNKNOWN) {
        WHP_LOGE("syscall", "cannot determine the guest ABI; pass it explicitly "
                            "to Syscall_Init rather than guessing");
        return Result::ABI;
    }

    oState.bActive = true;
    WHP_LOGI("syscall", "armed, abi=%s, guest LSTAR=0x%llx, trampoline=0x%llx",
             Abi_Name(oState.eAbi),
             static_cast<unsigned long long>(oState.u64OriginalLstar),
             static_cast<unsigned long long>(oState.u64TrampolineRip));
    return Result::OK;
}

Result Syscall_Fini(WhpVcpu& oVcpu) {
    SyscallState& oState = oVcpu.oSyscall;
    if (!oState.bActive) {
        return Result::OK;
    }
    // Put the guest's own LSTAR back where the run loop will write it to WHP, or
    // the guest calls into the trampoline after we are gone.
    oVcpu.u64Lstar = oState.u64OriginalLstar;
    oState.bActive = false;
    WHP_LOGI("syscall", "disarmed, restored LSTAR=0x%llx",
             static_cast<unsigned long long>(oState.u64OriginalLstar));
    return Result::OK;
}

Result Syscall_Register(WhpVcpu& oVcpu, u64 u64Number, SyscallMode eMode,
                        SyscallHandler pfnHandler, void* pData) {
    SyscallState& oState = oVcpu.oSyscall;
    if (!oState.bActive) {
        return Result::PERM;
    }

    // A REDIRECT/SUPPRESS with no handler is legitimate ("apply the default
    // outcome"), but worth a line: a REDIRECT with no handler returning zero is
    // indistinguishable from a handler that decided to return zero.
    if ((eMode == SyscallMode::REDIRECT || eMode == SyscallMode::SUPPRESS) && pfnHandler == nullptr) {
        WHP_LOGW("syscall", "call %llu registered with no handler; the result "
                            "will be the zero-initialised value",
                 static_cast<unsigned long long>(u64Number));
    }

    if (SyscallEntry* pExisting = Find_Entry(oState, u64Number)) {
        pExisting->eMode = eMode;
        pExisting->pfnHandler = pfnHandler;
        pExisting->pData = pData;
        return Result::OK;
    }

    SyscallEntry oEntry;
    oEntry.u64Number = u64Number;
    oEntry.eMode = eMode;
    oEntry.pfnHandler = pfnHandler;
    oEntry.pData = pData;
    oState.vEntries.push_back(oEntry);
    return Result::OK;
}

Result Syscall_Unregister(WhpVcpu& oVcpu, u64 u64Number) {
    SyscallState& oState = oVcpu.oSyscall;
    for (size_t i = 0; i < oState.vEntries.size(); ++i) {
        if (oState.vEntries[i].u64Number != u64Number) {
            continue;
        }
        // Order is not significant, so swap-with-last keeps this O(1).
        oState.vEntries[i] = oState.vEntries.back();
        oState.vEntries.pop_back();
        return Result::OK;
    }
    return Result::NOTFOUND;
}

Result Syscall_Set_Suppress_Value(WhpVcpu& oVcpu, u64 u64Number, SyscallRet iValue) {
    SyscallEntry* pEntry = Find_Entry(oVcpu.oSyscall, u64Number);
    if (pEntry == nullptr) {
        return Result::NOTFOUND;
    }
    pEntry->iSuppressValue = iValue;
    return Result::OK;
}

u32 Syscall_Decode_Entry_Length(const u8* pBytes, u32 u32Len) {
    if (pBytes == nullptr || u32Len < 2) {
        return 0;
    }
    // The three 2-byte forms are unambiguous.
    if (pBytes[0] == 0x0F && pBytes[1] == 0x05) return 2;  // SYSCALL
    if (pBytes[0] == 0x0F && pBytes[1] == 0x34) return 2;  // SYSENTER
    if (pBytes[0] == 0xCD && pBytes[1] == 0x2E) return 2;  // INT 0x2E

    // The 32-bit Windows compat stub is longer; the reliable way to find its end
    // is the single SYSCALL it eventually contains.
    for (u32 i = 0; i + 1 < u32Len; ++i) {
        if (pBytes[i] == 0x0F && pBytes[i + 1] == 0x05) {
            return i + 2;
        }
    }
    // 0 means "cannot resume safely"; guessing 2 would resume mid-instruction.
    return 0;
}

u32 Syscall_Instruction_Length(WhpVcpu& oVcpu, u64 u64Rip) {
    // Translate the linear address the guest stopped at into a guest physical
    // one - reading instruction bytes from the linear address as if it were
    // physical reads the wrong memory whenever paging is on.
    const u64 u64Gpa = oVcpu.Translate(u64Rip);
    if (u64Gpa == INVALID_PHYS_ADDR) {
        return 0;
    }
    u8 aBytes[8] = {};
    if (!oVcpu.Guest_Read(u64Gpa, aBytes, sizeof(aBytes))) {
        return 0;
    }
    return Syscall_Decode_Entry_Length(aBytes, sizeof(aBytes));
}

Result Syscall_Dispatch(WhpVcpu& oVcpu, SyscallSource eSource, SyscallRet* pResult) {
    SyscallState& oState = oVcpu.oSyscall;
    if (pResult == nullptr) {
        return Result::INVALID;
    }
    if (!oState.bActive) {
        return Result::PERM;
    }

    u32 auArgRegs[SYSCALL_MAX_ARGS];
    const u32 u32NumberReg = Abi_Number_Register(oState.eAbi);
    Abi_Arg_Registers(oState.eAbi, auArgRegs);

    SyscallCtx oCtx;
    oCtx.u64Number = oVcpu.au64Gpr[u32NumberReg];
    oCtx.eSource = eSource;
    oCtx.u64EntryRip = oVcpu.u64Rip;
    oCtx.u32Cpu = oVcpu.u32Cpu;
    oCtx.pVcpu = &oVcpu;

    const bool bCompat32 = Abi_Is_Compat32(oState.eAbi);
    for (u32 i = 0; i < SYSCALL_MAX_ARGS; ++i) {
        // In compat32 the argument registers are the 32-bit halves; the upper
        // half of the slot is not part of the argument.
        if (bCompat32 && auArgRegs[i] != 0) {
            oCtx.au64Args[i] = oVcpu.au64Gpr[auArgRegs[i]] & 0xFFFFFFFFull;
        } else {
            oCtx.au64Args[i] = oVcpu.au64Gpr[auArgRegs[i]];
        }
    }
    oCtx.u64UserRip = oCtx.au64Args[0];

    SyscallRet iValue = 0;
    oCtx.pResult = &iValue;

    SyscallEntry* pEntry = Find_Entry(oState, oCtx.u64Number);
    bool bHandled = false;

    if (pEntry == nullptr) {
        if (oState.eDefaultMode != SyscallMode::PASS) {
            ++oState.u64CountUnknown;
        }
        ++oState.u64CountPass;
    } else {
        oCtx.pPrivate = pEntry->pData;
        switch (pEntry->eMode) {
        case SyscallMode::NOTIFY:
            ++oState.u64CountNotify;
            if (pEntry->pfnHandler) (void)pEntry->pfnHandler(&oCtx);
            break;
        case SyscallMode::REDIRECT:
            ++oState.u64CountRedirect;
            iValue = 0;
            if (pEntry->pfnHandler) (void)pEntry->pfnHandler(&oCtx);
            bHandled = true;
            break;
        case SyscallMode::SUPPRESS:
            ++oState.u64CountSuppress;
            iValue = pEntry->iSuppressValue;
            if (pEntry->pfnHandler) (void)pEntry->pfnHandler(&oCtx);
            bHandled = true;
            break;
        case SyscallMode::PASS:
        default:
            ++oState.u64CountPass;
            if (pEntry->pfnHandler) (void)pEntry->pfnHandler(&oCtx);
            break;
        }
    }

    // Whether handled here or passed on, RIP has to move past the entry
    // instruction or the guest re-enters the syscall forever (a hang, not a
    // loop). The length is decoded, not assumed; 0 means unrecognised bytes.
    const u32 u32Length = Syscall_Instruction_Length(oVcpu, oCtx.u64EntryRip);
    if (u32Length == 0) {
        WHP_LOGE("syscall", "unrecognised entry instruction at 0x%llx; refusing to resume",
                 static_cast<unsigned long long>(oCtx.u64EntryRip));
        return Result::DECODE;
    }
    oVcpu.u64Rip = oCtx.u64EntryRip + u32Length;

    // In compat32 only the low 32 bits are the return value; the upper half is
    // architecturally undefined for the guest.
    if (bCompat32) {
        oVcpu.au64Gpr[ABI_RETURN_REGISTER] = static_cast<u64>(static_cast<u32>(iValue));
    } else {
        oVcpu.au64Gpr[ABI_RETURN_REGISTER] = static_cast<u64>(iValue);
    }

    *pResult = iValue;
    return bHandled ? Result::SYSCALL_HANDLED : Result::OK;
}

} // namespace animus::whp
