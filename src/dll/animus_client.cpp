// SPDX-License-Identifier: MIT
#include "animus_client.hpp"
#include <cstring>

namespace animus::client {

namespace {

HANDLE Resolve_Handle(HANDLE hIn, bool& rbOwned) {
    if (hIn != INVALID_HANDLE_VALUE) {
        rbOwned = false;
        return hIn;
    }
    rbOwned = true;
    return CreateFileW(
        ANIMUS_DOS_PATH,
        GENERIC_READ | GENERIC_WRITE,
        0, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
}

bool Send_Ioctl(HANDLE hDev, DWORD dwCode,
                const void* pIn,  DWORD cbIn,
                void*       pOut, DWORD cbOut,
                DWORD& rdwReturned) {
    return DeviceIoControl(
        hDev, dwCode,
        const_cast<void*>(pIn), cbIn,
        pOut, cbOut,
        &rdwReturned, nullptr) == TRUE;
}

} // namespace

HANDLE Open_Device() {
    return CreateFileW(
        ANIMUS_DOS_PATH,
        GENERIC_READ | GENERIC_WRITE,
        0, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
}

Result Ping(HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PING,
                                 nullptr, 0, nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_Status(AnimusStatusOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_STATUS,
                                 nullptr, 0,
                                 &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut))  return Result::BAD_REPLY;
    return Result::OK;
}

Result Start(AnimusStartOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_START,
                                 nullptr, 0,
                                 &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut))  return Result::BAD_REPLY;
    if (rOut.u32NtStatus != 0) return Result::DRIVER_ERROR;
    return Result::OK;
}

Result Stop(HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_STOP,
                                 nullptr, 0, nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Set_Log_Level(u32 u32Level, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    AnimusSetLogIn oIn = { u32Level, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SET_LOG,
                                 &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Set_Timing_Jitter(const AnimusTimingJitterIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_TIMING_JITTER_SET,
                                 &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Set_Shapeshift(const AnimusShapeshiftSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SHAPESHIFT_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Set_After_Scrub(const AnimusAfterScrubSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_AFTER_SCRUB_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_After_Scrub(AnimusAfterScrubStatsOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_AFTER_SCRUB_STATS,
                                 nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Set_Evade(const AnimusEvadeSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EVADE_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_Evade(AnimusEvadeStatsOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EVADE_STATS,
                                 nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Set_SmbiosWmi(const AnimusSmbiosWmiSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SMBIOSWMI_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_SmbiosWmi(AnimusSmbiosWmiStatsOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SMBIOSWMI_STATS,
                                 nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Set_Serial(const AnimusSerialSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SERIAL_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_Serial(AnimusSerialStatsOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SERIAL_STATS,
                                 nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Write_Serial(const AnimusSerialWriteIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SERIAL_WRITE,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Eval_Expr(const AnimusExprEvalIn& rIn, AnimusExprEvalOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EXPR_EVAL,
                                &rIn, sizeof(rIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Decode_Insn(const AnimusInsnDecodeIn& rIn, AnimusInsnDecodeOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_INSN_DECODE,
                                &rIn, sizeof(rIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Set_Idt_Guard(const AnimusIdtGuardSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_IDT_GUARD_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_Idt(AnimusIdtQueryOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_IDT_QUERY,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Verify_Idt(const AnimusIdtVerifyIn& rIn, AnimusIdtVerifyOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_IDT_VERIFY,
                                &rIn, sizeof(rIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Track_Process(u64 u64Pid, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusProcessTrackIn oIn = { u64Pid };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PROCESS_TRACK,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Untrack_Process(u64 u64Pid, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusProcessTrackIn oIn = { u64Pid };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PROCESS_UNTRACK,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Query_Process_List(AnimusProcessListOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PROCESS_LIST,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Run_SelfTest(u32 u32Mask, AnimusSelfTestOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusSelfTestIn oIn = { u32Mask, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SELFTEST,
                                &oIn, sizeof(oIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Syscall_Hook_Enable(HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SYSCALL_HOOK_ENABLE,
                                nullptr, 0, nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Syscall_Hook_Disable(HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SYSCALL_HOOK_DISABLE,
                                nullptr, 0, nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Drain_Syscall_Log(AnimusSyscallLogDrainOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SYSCALL_LOG_DRAIN,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Hook_Enforce_Wx(u64 u64GpaBase, u64 u64Size, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusHookWxIn oIn = { u64GpaBase, u64Size };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_HOOK_WX,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Hook_Add(u64 u64GpaTarget, u8 u8Perms, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    AnimusHookAddIn oIn = {};
    oIn.u64GpaTarget = u64GpaTarget;
    oIn.u8Perms      = u8Perms;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_HOOK_ADD,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Hook_Add_Ex(u64 u64GpaTarget, u32 u32Kind, const u8* pContent, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    AnimusHookAddExIn oIn = {};
    oIn.u64GpaTarget = u64GpaTarget;
    oIn.u32Kind      = u32Kind;
    if (pContent)
        memcpy(oIn.aContent, pContent, sizeof(oIn.aContent));
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_HOOK_ADD_EX,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Hook_Del(u64 u64GpaTarget, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusHookDelIn oIn = { u64GpaTarget };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_HOOK_DEL,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Bytecode_Install(u32 u32TriggerKind, u32 u32TriggerParam,
                        const u8* pProgram, u32 u32ProgramSize,
                        HANDLE hDevice) {
    if (!pProgram || u32ProgramSize == 0 || u32ProgramSize > ANIMUS_BYTECODE_MAX_PROGRAM)
        return Result::BAD_REPLY;
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    AnimusBytecodeInstallIn oIn = {};
    oIn.u32TriggerKind  = u32TriggerKind;
    oIn.u32TriggerParam = u32TriggerParam;
    oIn.u32ProgramSize  = u32ProgramSize;
    memcpy(oIn.aProgram, pProgram, u32ProgramSize);
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_BYTECODE_INSTALL,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Hook_Query(u64 u64GpaTarget, AnimusHookQueryOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusHookQueryIn oIn = { u64GpaTarget };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_HOOK_QUERY,
                                &oIn, sizeof(oIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Query_Exit_Stats(u32 u32VcpuIndex, AnimusExitStatsOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusExitStatsIn oIn = { u32VcpuIndex, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EXIT_STATS,
                                &oIn, sizeof(oIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Set_Exception_Bitmap(u32 u32Bitmap, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusExceptionBitmapIn oIn = { u32Bitmap, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SET_EXCEPTION_BITMAP,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Set_Intercept(u32 u32Intercept, bool bEnable, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusSetInterceptIn oIn = { u32Intercept, bEnable ? 1u : 0u };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SET_INTERCEPT,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Cpuid_Filter(const AnimusCpuidFilterIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_CPUID_FILTER,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Msr_Intercept(u32 u32Msr, u32 u32Flags, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusMsrInterceptIn oIn = { u32Msr, u32Flags };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_MSR_INTERCEPT,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Pml_Enable(bool bEnable, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusPmlEnableIn oIn = { bEnable ? 1u : 0u, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PML_ENABLE,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Pml_Drain(AnimusPmlDrainOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PML_DRAIN,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Read_Guest_Virt(u64 u64Cr3, u64 u64Va, u32 u32Size,
                       AnimusReadGuestVirtOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusReadGuestVirtIn oIn = { u64Cr3, u64Va, u32Size, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_READ_GUEST_VIRT,
                                &oIn, sizeof(oIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Write_Guest_Virt(u64 u64Cr3, u64 u64Va, const u8* pData, u32 u32Size,
                        HANDLE hDevice) {
    bool bOwned = false;
    if (!pData || u32Size == 0 || u32Size > 4096)
        return Result::BAD_REPLY;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    AnimusWriteGuestVirtIn oIn = {};
    oIn.u64Cr3  = u64Cr3;
    oIn.u64Va   = u64Va;
    oIn.u32Size = u32Size;
    memcpy(oIn.aData, pData, u32Size);
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_WRITE_GUEST_VIRT,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Set_Hw_Bp(u32 u32Slot, u32 u32Condition, u32 u32Length,
                 u32 u32VcpuIndex, u64 u64Address, const char* pszCondition,
                 HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    AnimusSetHwBpIn oIn = {};
    oIn.u32Slot = u32Slot;
    oIn.u32Condition = u32Condition;
    oIn.u32Length = u32Length;
    oIn.u32VcpuIndex = u32VcpuIndex;
    oIn.u64Address = u64Address;
    if (pszCondition) {
        strncpy_s(oIn.acCondition, sizeof(oIn.acCondition), pszCondition, _TRUNCATE);
    }
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SET_HW_BP,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Clear_Hw_Bp(u32 u32Slot, u32 u32VcpuIndex, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusClearHwBpIn oIn = { u32Slot, u32VcpuIndex };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_CLEAR_HW_BP,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result List_Hw_Bp(u32 u32VcpuIndex, AnimusListHwBpOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusListHwBpIn oIn = { u32VcpuIndex, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_LIST_HW_BP,
                                &oIn, sizeof(oIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Debug_Break(HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_DEBUG_BREAK,
                                nullptr, 0, nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Debug_Continue(HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_DEBUG_CONTINUE,
                                nullptr, 0, nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Debug_Status(AnimusDebugStatusOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_DEBUG_STATUS,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Debug_Core_Status(AnimusDebugCoreStatusOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_DEBUG_CORE_STATUS,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Debug_Continue_One(u32 u32VcpuIndex, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusDebugContinueOneIn oIn = { u32VcpuIndex, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_DEBUG_CONTINUE_ONE,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Single_Step(u32 u32VcpuIndex, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusSingleStepIn oIn = { u32VcpuIndex, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_SINGLE_STEP,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

// Blocks for as long as u32TimeoutMs says (0 = forever) - DeviceIoControl
// itself just waits for the IRP, which is however long Wait_For_Stop takes.
Result Wait_For_Event(u32 u32TimeoutMs, AnimusWaitEventOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusWaitEventIn oIn = { u32TimeoutMs, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_WAIT_EVENT,
                                &oIn, sizeof(oIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                 return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Io_Port_Intercept(u16 u16Port, bool bEnable, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusIoPortInterceptIn oIn = {
        u16Port, 0, static_cast<u32>(bEnable ? 1u : 0u)
    };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_IO_PORT_INTERCEPT,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Desc_Table_Intercept(u32 u32Register, bool bEnable, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusDescTableInterceptIn oIn = {
        u32Register, static_cast<u32>(bEnable ? 1u : 0u)
    };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_DESC_TABLE_INTERCEPT,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Cr_Write_Intercept(u32 u32CrNum, bool bEnable, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusCrWriteInterceptIn oIn = {
        u32CrNum, static_cast<u32>(bEnable ? 1u : 0u)
    };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_CR_WRITE_INTERCEPT,
                                &oIn, sizeof(oIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Get_Trap_Frame(u32 u32VcpuIndex, void* pOut, HANDLE hDevice) {
    if (!pOut) return Result::BAD_REPLY;
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    const AnimusGetTrapFrameIn oIn = { u32VcpuIndex, 0 };
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_GET_TRAP_FRAME,
                                &oIn, sizeof(oIn), pOut,
                                ANIMUS_TRAP_FRAME_SIZE, dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < ANIMUS_TRAP_FRAME_SIZE) return Result::BAD_REPLY;
    return Result::OK;
}

Result Walk_Callstack(const AnimusWalkCallstackIn& rIn,
                      AnimusWalkCallstackOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_WALK_CALLSTACK,
                                &rIn, sizeof(rIn), &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

} // namespace animus::client

// ---------- plain C exports for the DLL ----------

ANIMUS_API int Animus_Ping() {
    return static_cast<int>(animus::client::Ping());
}

ANIMUS_API int Animus_Query_Status(AnimusStatusOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Status(*pOut));
}

ANIMUS_API int Animus_Start(AnimusStartOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Start(*pOut));
}

ANIMUS_API int Animus_Stop() {
    return static_cast<int>(animus::client::Stop());
}

ANIMUS_API int Animus_Set_Log_Level(u32 u32Level) {
    return static_cast<int>(animus::client::Set_Log_Level(u32Level));
}

ANIMUS_API int Animus_Set_Timing_Jitter(const AnimusTimingJitterIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_Timing_Jitter(*pIn));
}

ANIMUS_API int Animus_Set_Shapeshift(const AnimusShapeshiftSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_Shapeshift(*pIn));
}

ANIMUS_API int Animus_Set_After_Scrub(const AnimusAfterScrubSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_After_Scrub(*pIn));
}

ANIMUS_API int Animus_Query_After_Scrub(AnimusAfterScrubStatsOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_After_Scrub(*pOut));
}

ANIMUS_API int Animus_Set_Evade(const AnimusEvadeSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_Evade(*pIn));
}

ANIMUS_API int Animus_Query_Evade(AnimusEvadeStatsOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Evade(*pOut));
}

ANIMUS_API int Animus_Set_SmbiosWmi(const AnimusSmbiosWmiSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_SmbiosWmi(*pIn));
}

ANIMUS_API int Animus_Query_SmbiosWmi(AnimusSmbiosWmiStatsOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_SmbiosWmi(*pOut));
}

ANIMUS_API int Animus_Set_Serial(const AnimusSerialSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_Serial(*pIn));
}

ANIMUS_API int Animus_Query_Serial(AnimusSerialStatsOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Serial(*pOut));
}

ANIMUS_API int Animus_Write_Serial(const AnimusSerialWriteIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Write_Serial(*pIn));
}

ANIMUS_API int Animus_Eval_Expr(const AnimusExprEvalIn* pIn, AnimusExprEvalOut* pOut) {
    if (!pIn || !pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Eval_Expr(*pIn, *pOut));
}

ANIMUS_API int Animus_Decode_Insn(const AnimusInsnDecodeIn* pIn, AnimusInsnDecodeOut* pOut) {
    if (!pIn || !pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Decode_Insn(*pIn, *pOut));
}

ANIMUS_API int Animus_Set_Idt_Guard(const AnimusIdtGuardSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_Idt_Guard(*pIn));
}

ANIMUS_API int Animus_Query_Idt(AnimusIdtQueryOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Idt(*pOut));
}

ANIMUS_API int Animus_Verify_Idt(const AnimusIdtVerifyIn* pIn, AnimusIdtVerifyOut* pOut) {
    if (!pIn || !pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Verify_Idt(*pIn, *pOut));
}

ANIMUS_API int Animus_Track_Process(u64 u64Pid) {
    return static_cast<int>(animus::client::Track_Process(u64Pid));
}

ANIMUS_API int Animus_Untrack_Process(u64 u64Pid) {
    return static_cast<int>(animus::client::Untrack_Process(u64Pid));
}

ANIMUS_API int Animus_List_Processes(AnimusProcessListOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Process_List(*pOut));
}

ANIMUS_API int Animus_Drain_Process_Events(AnimusProcessEventDrainOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Drain_Process_Events(*pOut));
}

ANIMUS_API int Animus_Run_SelfTest(u32 u32Mask, AnimusSelfTestOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Run_SelfTest(u32Mask, *pOut));
}

ANIMUS_API int Animus_Syscall_Hook_Enable() {
    return static_cast<int>(animus::client::Syscall_Hook_Enable());
}

ANIMUS_API int Animus_Syscall_Hook_Disable() {
    return static_cast<int>(animus::client::Syscall_Hook_Disable());
}

ANIMUS_API int Animus_Drain_Syscall_Log(AnimusSyscallLogDrainOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Drain_Syscall_Log(*pOut));
}

ANIMUS_API int Animus_Hook_Enforce_Wx(u64 u64GpaBase, u64 u64Size) {
    return static_cast<int>(animus::client::Hook_Enforce_Wx(u64GpaBase, u64Size));
}

ANIMUS_API int Animus_Hook_Add(u64 u64GpaTarget, u8 u8Perms) {
    return static_cast<int>(animus::client::Hook_Add(u64GpaTarget, u8Perms));
}

ANIMUS_API int Animus_Hook_Add_Ex(u64 u64GpaTarget, u32 u32Kind, const u8* pContent) {
    return static_cast<int>(animus::client::Hook_Add_Ex(u64GpaTarget, u32Kind, pContent));
}

ANIMUS_API int Animus_Hook_Del(u64 u64GpaTarget) {
    return static_cast<int>(animus::client::Hook_Del(u64GpaTarget));
}

ANIMUS_API int Animus_Bytecode_Install(u32 u32TriggerKind, u32 u32TriggerParam,
                                       const u8* pProgram, u32 u32ProgramSize) {
    return static_cast<int>(animus::client::Bytecode_Install(
        u32TriggerKind, u32TriggerParam, pProgram, u32ProgramSize));
}

ANIMUS_API int Animus_Hook_Query(u64 u64GpaTarget, AnimusHookQueryOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Hook_Query(u64GpaTarget, *pOut));
}

ANIMUS_API int Animus_Query_Exit_Stats(u32 u32VcpuIndex, AnimusExitStatsOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Exit_Stats(u32VcpuIndex, *pOut));
}

ANIMUS_API int Animus_Set_Exception_Bitmap(u32 u32Bitmap) {
    return static_cast<int>(animus::client::Set_Exception_Bitmap(u32Bitmap));
}

ANIMUS_API int Animus_Set_Intercept(u32 u32Intercept, int bEnable) {
    return static_cast<int>(animus::client::Set_Intercept(u32Intercept,
                                                          bEnable != 0));
}

ANIMUS_API int Animus_Cpuid_Filter(const AnimusCpuidFilterIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Cpuid_Filter(*pIn));
}

ANIMUS_API int Animus_Msr_Intercept(u32 u32Msr, u32 u32Flags) {
    return static_cast<int>(animus::client::Msr_Intercept(u32Msr, u32Flags));
}

ANIMUS_API int Animus_Pml_Enable(int bEnable) {
    return static_cast<int>(animus::client::Pml_Enable(bEnable != 0));
}

ANIMUS_API int Animus_Pml_Drain(AnimusPmlDrainOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Pml_Drain(*pOut));
}

ANIMUS_API int Animus_Read_Guest_Virt(u64 u64Cr3, u64 u64Va, u32 u32Size,
                                      AnimusReadGuestVirtOut* pOut) {
    if (!pOut || u32Size == 0 || u32Size > 4096)
        return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Read_Guest_Virt(u64Cr3, u64Va,
                                                            u32Size, *pOut));
}

ANIMUS_API int Animus_Write_Guest_Virt(u64 u64Cr3, u64 u64Va,
                                       const u8* pData, u32 u32Size) {
    return static_cast<int>(animus::client::Write_Guest_Virt(u64Cr3, u64Va,
                                                             pData, u32Size));
}

ANIMUS_API int Animus_Set_Hw_Bp(u32 u32Slot, u32 u32Condition, u32 u32Length,
                                u32 u32VcpuIndex, u64 u64Address,
                                const char* pszCondition) {
    return static_cast<int>(animus::client::Set_Hw_Bp(u32Slot, u32Condition,
                                                      u32Length, u32VcpuIndex,
                                                      u64Address, pszCondition));
}

ANIMUS_API int Animus_Clear_Hw_Bp(u32 u32Slot, u32 u32VcpuIndex) {
    return static_cast<int>(animus::client::Clear_Hw_Bp(u32Slot, u32VcpuIndex));
}

ANIMUS_API int Animus_List_Hw_Bp(u32 u32VcpuIndex, AnimusListHwBpOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::List_Hw_Bp(u32VcpuIndex, *pOut));
}

ANIMUS_API int Animus_Debug_Break() {
    return static_cast<int>(animus::client::Debug_Break());
}

ANIMUS_API int Animus_Debug_Continue() {
    return static_cast<int>(animus::client::Debug_Continue());
}

ANIMUS_API int Animus_Debug_Status(AnimusDebugStatusOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Debug_Status(*pOut));
}

ANIMUS_API int Animus_Debug_Core_Status(AnimusDebugCoreStatusOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Debug_Core_Status(*pOut));
}

ANIMUS_API int Animus_Debug_Continue_One(u32 u32VcpuIndex) {
    return static_cast<int>(animus::client::Debug_Continue_One(u32VcpuIndex));
}

ANIMUS_API int Animus_Single_Step(u32 u32VcpuIndex) {
    return static_cast<int>(animus::client::Single_Step(u32VcpuIndex));
}

ANIMUS_API int Animus_Wait_For_Event(u32 u32TimeoutMs, AnimusWaitEventOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Wait_For_Event(u32TimeoutMs, *pOut));
}

ANIMUS_API int Animus_Io_Port_Intercept(u16 u16Port, int bEnable) {
    return static_cast<int>(animus::client::Io_Port_Intercept(u16Port,
                                                              bEnable != 0));
}

ANIMUS_API int Animus_Desc_Table_Intercept(u32 u32Register, int bEnable) {
    return static_cast<int>(animus::client::Desc_Table_Intercept(
        u32Register, bEnable != 0));
}

ANIMUS_API int Animus_Cr_Write_Intercept(u32 u32CrNum, int bEnable) {
    return static_cast<int>(animus::client::Cr_Write_Intercept(
        u32CrNum, bEnable != 0));
}

ANIMUS_API int Animus_Get_Trap_Frame(u32 u32VcpuIndex, void* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Get_Trap_Frame(u32VcpuIndex, pOut));
}

ANIMUS_API int Animus_Walk_Callstack(const AnimusWalkCallstackIn* pIn,
                                     AnimusWalkCallstackOut* pOut) {
    if (!pIn || !pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Walk_Callstack(*pIn, *pOut));
}

Result Set_Exit_Trace(const AnimusExitTraceSetIn& rIn, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EXIT_TRACE_SET,
                                &rIn, sizeof(rIn), nullptr, 0, dwRet);
    if (bOwned) CloseHandle(h);
    return bOk ? Result::OK : Result::WIN32_ERROR;
}

Result Drain_Exit_Trace(AnimusExitTraceDrainOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EXIT_TRACE_DRAIN,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

Result Drain_Process_Events(AnimusProcessEventDrainOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_PROCESS_EVENTS_DRAIN,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

ANIMUS_API int Animus_Set_Exit_Trace(const AnimusExitTraceSetIn* pIn) {
    if (!pIn) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Set_Exit_Trace(*pIn));
}

ANIMUS_API int Animus_Drain_Exit_Trace(AnimusExitTraceDrainOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Drain_Exit_Trace(*pOut));
}

Result Query_Exit_Trace(AnimusExitTraceStatsOut& rOut, HANDLE hDevice) {
    bool bOwned = false;
    HANDLE h = Resolve_Handle(hDevice, bOwned);
    if (h == INVALID_HANDLE_VALUE)
        return Result::WIN32_ERROR;
    DWORD dwRet = 0;
    const bool bOk = Send_Ioctl(h, ANIMUS_IOCTL_EXIT_TRACE_STATS,
                                nullptr, 0, &rOut, sizeof(rOut), dwRet);
    if (bOwned) CloseHandle(h);
    if (!bOk)                  return Result::WIN32_ERROR;
    if (dwRet < sizeof(rOut)) return Result::BAD_REPLY;
    return Result::OK;
}

ANIMUS_API int Animus_Query_Exit_Trace(AnimusExitTraceStatsOut* pOut) {
    if (!pOut) return static_cast<int>(animus::client::Result::BAD_REPLY);
    return static_cast<int>(animus::client::Query_Exit_Trace(*pOut));
}
