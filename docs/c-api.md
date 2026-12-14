# C API

Link `Animus.lib` (ships with `Animus.dll`) and include
`src/dll/animus_client.hpp`. Every export is plain C with no C++ types in the
signatures so anything with a C FFI can call it. Payload structs are in
[`src/driver/ioctl.hpp`](../src/driver/ioctl.hpp), the one header shared by
kernel and user mode. C++ callers can use the `animus::client` namespace in
the same header for default args and explicit device handles.

## Return codes

| value | meaning | where to look |
|---|---|---|
| `0` | ok | - |
| `-1` | Win32 failure (device not open or access denied or IOCTL failed) | `GetLastError()` |
| `-2` | the driver rejected it | the `u32NtStatus` field of the out struct, where there is one |
| `-3` | short or garbled reply | usually a DLL/driver version mismatch - compare `AnimusStatusOut::u32ApiVersion` with `ANIMUS_API_VERSION` |

## Small example

```c
#include "animus_client.hpp"
#include <stdio.h>

int main(void) {
    if (Animus_Ping() != 0) { puts("driver not loaded"); return 1; }

    AnimusStatusOut st;
    if (Animus_Query_Status(&st) == 0 && st.u32ApiVersion != ANIMUS_API_VERSION)
        puts("warning: DLL and driver API versions differ");

    AnimusStartOut start;
    if (Animus_Start(&start) != 0) {
        printf("start failed: 0x%x\n", start.u32NtStatus);
        return 1;
    }

    /* break on exec, every LP, only when rcx == 0x10 */
    Animus_Set_Hw_Bp(0, ANIMUS_BP_EXEC, ANIMUS_BP_LEN_1, 0xFFFFFFFF,
                     0xfffff80012345678ull, "rcx == 0x10");

    Animus_Stop();
    return 0;
}
```

`u32Condition` is `ANIMUS_BP_EXEC`/`_WRITE`/`_IO`/`_RW`. `u32Length` is
`ANIMUS_BP_LEN_1`/`_2`/`_4`/`_8`; those are DR7 encodings, not byte counts
(`ANIMUS_BP_LEN_1` is 0, and exec breakpoints have to use it). `u32VcpuIndex`
`0xFFFFFFFF` means every LP. `pszCondition` can be `NULL`. Conditions are
validated when you set them, so a bad expression fails the call instead of
silently never firing.

More complete programs are in [`examples/`](../examples/).

## Exports by area

### Lifecycle and diagnostics

```c
int Animus_Ping(void);
int Animus_Query_Status(AnimusStatusOut* pOut);
int Animus_Start(AnimusStartOut* pOut);
int Animus_Stop(void);
int Animus_Set_Log_Level(u32 u32Level);                       /* 0..5 */
int Animus_Run_SelfTest(u32 u32Mask, AnimusSelfTestOut* pOut);
int Animus_Query_Exit_Stats(u32 u32VcpuIndex, AnimusExitStatsOut* pOut);
```

### Debugger

```c
int Animus_Set_Hw_Bp(u32 u32Slot, u32 u32Condition, u32 u32Length,
                     u32 u32VcpuIndex, u64 u64Address, const char* pszCondition);
int Animus_Clear_Hw_Bp(u32 u32Slot, u32 u32VcpuIndex);
int Animus_List_Hw_Bp(u32 u32VcpuIndex, AnimusListHwBpOut* pOut);
int Animus_Debug_Break(void);
int Animus_Debug_Continue(void);
int Animus_Debug_Status(AnimusDebugStatusOut* pOut);
int Animus_Get_Trap_Frame(u32 u32VcpuIndex, void* pOut);     /* 0x190-byte KTRAP_FRAME */
int Animus_Walk_Callstack(const AnimusWalkCallstackIn* pIn, AnimusWalkCallstackOut* pOut);
int Animus_Set_Exit_Trace(const AnimusExitTraceSetIn* pIn);
int Animus_Query_Exit_Trace(AnimusExitTraceStatsOut* pOut);
int Animus_Drain_Exit_Trace(AnimusExitTraceDrainOut* pOut);
int Animus_Eval_Expr(const AnimusExprEvalIn* pIn, AnimusExprEvalOut* pOut);
int Animus_Decode_Insn(const AnimusInsnDecodeIn* pIn, AnimusInsnDecodeOut* pOut);
```

### Guest memory, hooks, dirty logging

```c
int Animus_Read_Guest_Virt(u64 u64Cr3, u64 u64Va, u32 u32Size, AnimusReadGuestVirtOut* pOut);
int Animus_Write_Guest_Virt(u64 u64Cr3, u64 u64Va, const u8* pData, u32 u32Size);
int Animus_Hook_Add(u64 u64GpaTarget, u8 u8Perms);           /* bit0 R, bit1 W, bit2 X */
int Animus_Hook_Del(u64 u64GpaTarget);
int Animus_Hook_Query(u64 u64GpaTarget, AnimusHookQueryOut* pOut);
int Animus_Hook_Enforce_Wx(u64 u64GpaBase, u64 u64Size);
int Animus_Pml_Enable(int bEnable);                           /* Intel only */
int Animus_Pml_Drain(AnimusPmlDrainOut* pOut);
```

### Intercepts and syscall tracing

```c
int Animus_Set_Intercept(u32 u32Intercept, int bEnable);
int Animus_Set_Exception_Bitmap(u32 u32Bitmap);
int Animus_Msr_Intercept(u32 u32Msr, u32 u32Flags);
int Animus_Io_Port_Intercept(u16 u16Port, int bEnable);
int Animus_Cpuid_Filter(const AnimusCpuidFilterIn* pIn);
int Animus_Desc_Table_Intercept(u32 u32Register, int bEnable);  /* Intel only */
int Animus_Cr_Write_Intercept(u32 u32CrNum, int bEnable);
int Animus_Syscall_Hook_Enable(void);
int Animus_Syscall_Hook_Disable(void);
int Animus_Drain_Syscall_Log(AnimusSyscallLogDrainOut* pOut);
```

### Transparency and process scoping

```c
int Animus_Set_Shapeshift(const AnimusShapeshiftSetIn* pIn);  /* before Animus_Start */
int Animus_Set_Timing_Jitter(const AnimusTimingJitterIn* pIn);
int Animus_Track_Process(u64 u64Pid);
int Animus_Untrack_Process(u64 u64Pid);
int Animus_List_Processes(AnimusProcessListOut* pOut);
```

### Optional layers

```c
int Animus_Set_After_Scrub(const AnimusAfterScrubSetIn* pIn);
int Animus_Query_After_Scrub(AnimusAfterScrubStatsOut* pOut);
int Animus_Set_Evade(const AnimusEvadeSetIn* pIn);
int Animus_Query_Evade(AnimusEvadeStatsOut* pOut);
int Animus_Set_SmbiosWmi(const AnimusSmbiosWmiSetIn* pIn);
int Animus_Query_SmbiosWmi(AnimusSmbiosWmiStatsOut* pOut);
int Animus_Set_Serial(const AnimusSerialSetIn* pIn);
int Animus_Query_Serial(AnimusSerialStatsOut* pOut);
int Animus_Write_Serial(const AnimusSerialWriteIn* pIn);
int Animus_Set_Idt_Guard(const AnimusIdtGuardSetIn* pIn);
int Animus_Query_Idt(AnimusIdtQueryOut* pOut);
int Animus_Verify_Idt(const AnimusIdtVerifyIn* pIn, AnimusIdtVerifyOut* pOut);
```

## Talking to the device directly

The DLL is a thin wrapper if you would rather not link it: open `\\.\Animus`
with `CreateFileW`, then `DeviceIoControl` with the `ANIMUS_IOCTL_*` codes
from `ioctl.hpp`. Every IOCTL is `METHOD_BUFFERED`, and the device's SDDL only
lets in SYSTEM and Administrators.
