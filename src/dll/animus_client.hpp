// SPDX-License-Identifier: MIT
//
// user-mode client library public API.
//
// Thin Win32 wrapper: opens \\.\Animus, sends IOCTLs, returns typed results.
// Every function opens a fresh handle unless one is passed in.
//
// Build as Animus.dll or link the .cpp directly into a console app.
#pragma once

#include <windows.h>
#include "../driver/ioctl.hpp"

// Export/import toggle: the DLL build defines ANIMUS_DLL_EXPORT.
#ifdef ANIMUS_DLL_EXPORT
#  define ANIMUS_API extern "C" __declspec(dllexport)
#elif defined(ANIMUS_DLL_IMPORT)
#  define ANIMUS_API extern "C" __declspec(dllimport)
#else
#  define ANIMUS_API
#endif

// Raw KtrapFrame snapshot size (see core/debug/ktrap_frame.hpp). The client
// passes an opaque buffer through for the trapframe IOCTL.
constexpr u32 ANIMUS_TRAP_FRAME_SIZE = 0x190;

namespace animus::client {

enum class Result : int {
    OK           =  0,
    WIN32_ERROR  = -1,
    DRIVER_ERROR = -2,
    BAD_REPLY    = -3,
};

HANDLE Open_Device();
Result Ping(HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Status(AnimusStatusOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Start(AnimusStartOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Stop(HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Log_Level(u32 u32Level, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Timing_Jitter(const AnimusTimingJitterIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Shapeshift(const AnimusShapeshiftSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_After_Scrub(const AnimusAfterScrubSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_After_Scrub(AnimusAfterScrubStatsOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Evade(const AnimusEvadeSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Evade(AnimusEvadeStatsOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_SmbiosWmi(const AnimusSmbiosWmiSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_SmbiosWmi(AnimusSmbiosWmiStatsOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Serial(const AnimusSerialSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Serial(AnimusSerialStatsOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Write_Serial(const AnimusSerialWriteIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Eval_Expr(const AnimusExprEvalIn& rIn, AnimusExprEvalOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Decode_Insn(const AnimusInsnDecodeIn& rIn, AnimusInsnDecodeOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Idt_Guard(const AnimusIdtGuardSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Idt(AnimusIdtQueryOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Verify_Idt(const AnimusIdtVerifyIn& rIn, AnimusIdtVerifyOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Track_Process(u64 u64Pid, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Untrack_Process(u64 u64Pid, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Process_List(AnimusProcessListOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Run_SelfTest(u32 u32Mask, AnimusSelfTestOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Syscall_Hook_Enable(HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Syscall_Hook_Disable(HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Drain_Syscall_Log(AnimusSyscallLogDrainOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Hook_Enforce_Wx(u64 u64GpaBase, u64 u64Size, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Hook_Add(u64 u64GpaTarget, u8 u8Perms, HANDLE hDevice = INVALID_HANDLE_VALUE);
// pContent is ANIMUS_HOOK_CONTENT_SIZE bytes - the decoy/patch page for
// ANIMUS_HOOK_KIND_EXEC/WRITE_SHADOW/READ_SHADOW; may be null for the two
// ANIMUS_HOOK_KIND_MBEC_* kinds (ignored there - see HookKind in
// core/hook/hook.hpp).
Result Hook_Add_Ex(u64 u64GpaTarget, u32 u32Kind, const u8* pContent,
                   HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Hook_Del(u64 u64GpaTarget, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Bytecode_Install(u32 u32TriggerKind, u32 u32TriggerParam,
                        const u8* pProgram, u32 u32ProgramSize,
                        HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Hook_Query(u64 u64GpaTarget, AnimusHookQueryOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Exit_Stats(u32 u32VcpuIndex, AnimusExitStatsOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Exception_Bitmap(u32 u32Bitmap, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Intercept(u32 u32Intercept, bool bEnable, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Cpuid_Filter(const AnimusCpuidFilterIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Msr_Intercept(u32 u32Msr, u32 u32Flags, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Pml_Enable(bool bEnable, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Pml_Drain(AnimusPmlDrainOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Read_Guest_Virt(u64 u64Cr3, u64 u64Va, u32 u32Size,
                        AnimusReadGuestVirtOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Write_Guest_Virt(u64 u64Cr3, u64 u64Va, const u8* pData, u32 u32Size,
                         HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Hw_Bp(u32 u32Slot, u32 u32Condition, u32 u32Length,
                 u32 u32VcpuIndex, u64 u64Address, const char* pszCondition = nullptr,
                 HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Clear_Hw_Bp(u32 u32Slot, u32 u32VcpuIndex, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result List_Hw_Bp(u32 u32VcpuIndex, AnimusListHwBpOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Debug_Break(HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Debug_Continue(HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Debug_Status(AnimusDebugStatusOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Debug_Core_Status(AnimusDebugCoreStatusOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Debug_Continue_One(u32 u32VcpuIndex, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Single_Step(u32 u32VcpuIndex, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Wait_For_Event(u32 u32TimeoutMs, AnimusWaitEventOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Io_Port_Intercept(u16 u16Port, bool bEnable, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Desc_Table_Intercept(u32 u32Register, bool bEnable, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Cr_Write_Intercept(u32 u32CrNum, bool bEnable, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Get_Trap_Frame(u32 u32VcpuIndex, void* pOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Walk_Callstack(const AnimusWalkCallstackIn& rIn, AnimusWalkCallstackOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Set_Exit_Trace(const AnimusExitTraceSetIn& rIn, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Drain_Exit_Trace(AnimusExitTraceDrainOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Query_Exit_Trace(AnimusExitTraceStatsOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);
Result Drain_Process_Events(AnimusProcessEventDrainOut& rOut, HANDLE hDevice = INVALID_HANDLE_VALUE);

} // namespace animus::client

// Plain C exports for the DLL - stable ABI without name mangling.
ANIMUS_API int  Animus_Ping();
ANIMUS_API int  Animus_Query_Status(AnimusStatusOut* pOut);
ANIMUS_API int  Animus_Start(AnimusStartOut* pOut);
ANIMUS_API int  Animus_Stop();
ANIMUS_API int  Animus_Set_Log_Level(u32 u32Level);
ANIMUS_API int  Animus_Set_Timing_Jitter(const AnimusTimingJitterIn* pIn);
ANIMUS_API int  Animus_Set_Shapeshift(const AnimusShapeshiftSetIn* pIn);
ANIMUS_API int  Animus_Set_After_Scrub(const AnimusAfterScrubSetIn* pIn);
ANIMUS_API int  Animus_Query_After_Scrub(AnimusAfterScrubStatsOut* pOut);
ANIMUS_API int  Animus_Set_Evade(const AnimusEvadeSetIn* pIn);
ANIMUS_API int  Animus_Query_Evade(AnimusEvadeStatsOut* pOut);
ANIMUS_API int  Animus_Set_SmbiosWmi(const AnimusSmbiosWmiSetIn* pIn);
ANIMUS_API int  Animus_Query_SmbiosWmi(AnimusSmbiosWmiStatsOut* pOut);
ANIMUS_API int  Animus_Set_Serial(const AnimusSerialSetIn* pIn);
ANIMUS_API int  Animus_Query_Serial(AnimusSerialStatsOut* pOut);
ANIMUS_API int  Animus_Write_Serial(const AnimusSerialWriteIn* pIn);
ANIMUS_API int  Animus_Eval_Expr(const AnimusExprEvalIn* pIn, AnimusExprEvalOut* pOut);
ANIMUS_API int  Animus_Decode_Insn(const AnimusInsnDecodeIn* pIn, AnimusInsnDecodeOut* pOut);
ANIMUS_API int  Animus_Set_Idt_Guard(const AnimusIdtGuardSetIn* pIn);
ANIMUS_API int  Animus_Query_Idt(AnimusIdtQueryOut* pOut);
ANIMUS_API int  Animus_Verify_Idt(const AnimusIdtVerifyIn* pIn, AnimusIdtVerifyOut* pOut);
ANIMUS_API int  Animus_Track_Process(u64 u64Pid);
ANIMUS_API int  Animus_Untrack_Process(u64 u64Pid);
ANIMUS_API int  Animus_List_Processes(AnimusProcessListOut* pOut);
ANIMUS_API int  Animus_Drain_Process_Events(AnimusProcessEventDrainOut* pOut);
ANIMUS_API int  Animus_Run_SelfTest(u32 u32Mask, AnimusSelfTestOut* pOut);
ANIMUS_API int  Animus_Syscall_Hook_Enable();
ANIMUS_API int  Animus_Syscall_Hook_Disable();
ANIMUS_API int  Animus_Drain_Syscall_Log(AnimusSyscallLogDrainOut* pOut);
ANIMUS_API int  Animus_Hook_Enforce_Wx(u64 u64GpaBase, u64 u64Size);
ANIMUS_API int  Animus_Hook_Add(u64 u64GpaTarget, u8 u8Perms);
ANIMUS_API int  Animus_Hook_Add_Ex(u64 u64GpaTarget, u32 u32Kind, const u8* pContent);
ANIMUS_API int  Animus_Bytecode_Install(u32 u32TriggerKind, u32 u32TriggerParam,
                                        const u8* pProgram, u32 u32ProgramSize);
ANIMUS_API int  Animus_Hook_Del(u64 u64GpaTarget);
ANIMUS_API int  Animus_Hook_Query(u64 u64GpaTarget, AnimusHookQueryOut* pOut);
ANIMUS_API int  Animus_Query_Exit_Stats(u32 u32VcpuIndex, AnimusExitStatsOut* pOut);
ANIMUS_API int  Animus_Set_Exception_Bitmap(u32 u32Bitmap);
ANIMUS_API int  Animus_Set_Intercept(u32 u32Intercept, int bEnable);
ANIMUS_API int  Animus_Cpuid_Filter(const AnimusCpuidFilterIn* pIn);
ANIMUS_API int  Animus_Msr_Intercept(u32 u32Msr, u32 u32Flags);
ANIMUS_API int  Animus_Pml_Enable(int bEnable);
ANIMUS_API int  Animus_Pml_Drain(AnimusPmlDrainOut* pOut);
ANIMUS_API int  Animus_Read_Guest_Virt(u64 u64Cr3, u64 u64Va, u32 u32Size, AnimusReadGuestVirtOut* pOut);
ANIMUS_API int  Animus_Write_Guest_Virt(u64 u64Cr3, u64 u64Va, const u8* pData, u32 u32Size);
ANIMUS_API int  Animus_Set_Hw_Bp(u32 u32Slot, u32 u32Condition, u32 u32Length, u32 u32VcpuIndex, u64 u64Address, const char* pszCondition);
ANIMUS_API int  Animus_Clear_Hw_Bp(u32 u32Slot, u32 u32VcpuIndex);
ANIMUS_API int  Animus_List_Hw_Bp(u32 u32VcpuIndex, AnimusListHwBpOut* pOut);
ANIMUS_API int  Animus_Debug_Break();
ANIMUS_API int  Animus_Debug_Continue();
ANIMUS_API int  Animus_Debug_Status(AnimusDebugStatusOut* pOut);
ANIMUS_API int  Animus_Debug_Core_Status(AnimusDebugCoreStatusOut* pOut);
ANIMUS_API int  Animus_Debug_Continue_One(u32 u32VcpuIndex);
ANIMUS_API int  Animus_Single_Step(u32 u32VcpuIndex);
ANIMUS_API int  Animus_Wait_For_Event(u32 u32TimeoutMs, AnimusWaitEventOut* pOut);
ANIMUS_API int  Animus_Io_Port_Intercept(u16 u16Port, int bEnable);
ANIMUS_API int  Animus_Desc_Table_Intercept(u32 u32Register, int bEnable);
ANIMUS_API int  Animus_Cr_Write_Intercept(u32 u32CrNum, int bEnable);
ANIMUS_API int  Animus_Get_Trap_Frame(u32 u32VcpuIndex, void* pOut);
ANIMUS_API int  Animus_Walk_Callstack(const AnimusWalkCallstackIn* pIn, AnimusWalkCallstackOut* pOut);
ANIMUS_API int  Animus_Set_Exit_Trace(const AnimusExitTraceSetIn* pIn);
ANIMUS_API int  Animus_Drain_Exit_Trace(AnimusExitTraceDrainOut* pOut);
ANIMUS_API int  Animus_Query_Exit_Trace(AnimusExitTraceStatsOut* pOut);
