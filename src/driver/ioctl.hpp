// SPDX-License-Identifier: MIT
//
// IOCTL contract between Animus.sys and the user-mode DLL.
//
// This header is the only file included by BOTH the kernel driver and the DLL.
// It must compile in both environments:
//   Kernel: _KERNEL_MODE defined, ntddk.h available, using kernel types.
//   User:   _KERNEL_MODE not defined, winioctl.h, using Win32 types.
//
// All payload structs use fixed-width types and explicit padding so layout is
// identical in 32-bit and 64-bit usermode against a 64-bit driver.
#pragma once

#if defined(_KERNEL_MODE)
#  include <ntddk.h>     // CTL_CODE, FILE_* constants
#else
#  include <windows.h>
#  include <winioctl.h>
#endif
// Fixed-width aliases used by every payload struct below. Defined for both
// builds so this contract header is self-contained: the kernel's own headers
// don't provide these short names, and animus::types (shared/types.hpp) pulls
// in <ntddk.h> so it can't be included from user mode. Both environments agree
// on these widths, so a single plain-C set of typedefs keeps the two sides in
// lockstep.
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed long long   i64;

// ---- Device names -----------------------------------------------------------
// These are the NT device object name and Win32 accessible path.
// The driver creates \Device\Animus; the DLL opens \\.\Animus.
#define ANIMUS_DEVICE_NAME   L"\\Device\\Animus"
#define ANIMUS_SYMLINK_NAME  L"\\DosDevices\\Animus"
#define ANIMUS_DOS_PATH      L"\\\\.\\Animus"

// ---- IOCTL codes ------------------------------------------------------------
// Device type in the vendor-reserved range (0x8000 = IHV).
#define ANIMUS_DEVICE_TYPE  0x8000u

#define ANIMUS_IOCTL(fn) \
    CTL_CODE(ANIMUS_DEVICE_TYPE, (fn), METHOD_BUFFERED, FILE_ANY_ACCESS)

// Function codes (0x800 - 0x8FF are ours).
#define ANIMUS_IOCTL_PING       ANIMUS_IOCTL(0x800)  // liveness check
#define ANIMUS_IOCTL_STATUS     ANIMUS_IOCTL(0x801)  // query engine status
#define ANIMUS_IOCTL_START      ANIMUS_IOCTL(0x802)  // bring hypervisor up
#define ANIMUS_IOCTL_STOP       ANIMUS_IOCTL(0x803)  // tear down
#define ANIMUS_IOCTL_SET_LOG    ANIMUS_IOCTL(0x804)  // adjust log level at runtime

// ---- Payload structs --------------------------------------------------------
// All structs are packed to 8-byte boundaries with no hidden padding.
// Kernel and usermode see identical layouts.

// ANIMUS_IOCTL_PING - no input, no output.

// ANIMUS_IOCTL_STATUS - no input; output = AnimusStatusOut.
struct AnimusStatusOut {
    u32  u32ApiVersion;     // ANIMUS_API_VERSION constant
    u32  u32Vendor;         // 0=unknown, 1=Intel, 2=AMD
    u32  u32LpCount;        // logical processor count
    u32  u32Flags;          // ANIMUS_FLAG_* bitmask
    char szBackendName[32]; // backend name string (null-terminated)
    char szVersion[32];     // driver version string (null-terminated)
};

// Bumped to 2 when AnimusSetHwBpIn gained acCondition (conditional hardware
// breakpoints). The driver still accepts a v1-sized SET_HW_BP input, so an
// old DLL keeps working - but a client needs to be able to tell whether the
// condition field means anything, rather than guessing from struct size.
#define ANIMUS_API_VERSION   2u
#define ANIMUS_FLAG_RUNNING  (1u << 0)  // hypervisor is active on all LPs
#define ANIMUS_FLAG_HV_NEST  (1u << 1)  // another hypervisor was detected at init

// ANIMUS_IOCTL_START - no input; output = AnimusStartOut.
struct AnimusStartOut {
    u32 u32NtStatus;        // NTSTATUS from Start()
    u32 u32LpsFailed;       // number of LPs that did not come up
};

// ANIMUS_IOCTL_STOP - no input, no output.

// ANIMUS_IOCTL_SET_LOG - input = AnimusSetLogIn; no output.
struct AnimusSetLogIn {
    u32 u32Level;           // 0=NONE 1=ERR 2=WARN 3=INFO 4=DBG 5=TRACE
    u32 _pad;
};

// ---- Hook / permission IOCTLs -----------------------------------------------
#define ANIMUS_IOCTL_HOOK_WX    ANIMUS_IOCTL(0x805)  // enforce W^X on a GPA range
#define ANIMUS_IOCTL_HOOK_ADD   ANIMUS_IOCTL(0x806)  // add a page hook
#define ANIMUS_IOCTL_HOOK_DEL   ANIMUS_IOCTL(0x807)  // remove a page hook
#define ANIMUS_IOCTL_HOOK_QUERY ANIMUS_IOCTL(0x808)  // query hook/page permissions

// ANIMUS_IOCTL_HOOK_WX - input = AnimusHookWxIn; no output.
struct AnimusHookWxIn {
    u64 u64GpaBase;
    u64 u64Size;
};

// ANIMUS_IOCTL_HOOK_ADD - input = AnimusHookAddIn; no output.
struct AnimusHookAddIn {
    u64 u64GpaTarget;
    u8  u8Perms;            // SLAT_PERM_* bits
    u8  _pad[7];
};

// ANIMUS_IOCTL_HOOK_DEL - input = AnimusHookDelIn; no output.
struct AnimusHookDelIn {
    u64 u64GpaTarget;
};

// ANIMUS_IOCTL_HOOK_QUERY - input = AnimusHookQueryIn; output = AnimusHookQueryOut.
struct AnimusHookQueryIn {
    u64 u64GpaTarget;
};

struct AnimusHookQueryOut {
    u8  u8Perms;
    u8  bHooked;
    u8  _pad[6];
};

// ---- Performance / diagnostics IOCTLs ----------------------------------------
#define ANIMUS_IOCTL_EXIT_STATS ANIMUS_IOCTL(0x810)  // query per-VCPU exit stats

// ANIMUS_IOCTL_EXIT_STATS - input = AnimusExitStatsIn; output = AnimusExitStatsOut.
struct AnimusExitStatsIn {
    u32 u32VcpuIndex;       // which VCPU (0-based LP index)
    u32 _pad;
};

#define ANIMUS_MAX_EXIT_REASONS 32

struct AnimusExitStatsOut {
    u64 u64Total;
    u64 au64Counts[ANIMUS_MAX_EXIT_REASONS];
};

// ---- Exception bitmap IOCTL --------------------------------------------------
#define ANIMUS_IOCTL_SET_EXCEPTION_BITMAP ANIMUS_IOCTL(0x811)

struct AnimusExceptionBitmapIn {
    u32 u32Bitmap;          // bit N = intercept exception #N
    u32 _pad;
};

// ---- Dynamic intercept toggling ----------------------------------------------
#define ANIMUS_IOCTL_SET_INTERCEPT ANIMUS_IOCTL(0x812)

struct AnimusSetInterceptIn {
    u32 u32Intercept;       // ANIMUS_INTERCEPT_* code
    u32 u32Enable;          // 1 = enable, 0 = disable
};

#define ANIMUS_INTERCEPT_RDTSC      0
#define ANIMUS_INTERCEPT_RDPMC      1
#define ANIMUS_INTERCEPT_CPUID      2
#define ANIMUS_INTERCEPT_HLT        3
#define ANIMUS_INTERCEPT_INVLPG     4
#define ANIMUS_INTERCEPT_IO         5
#define ANIMUS_INTERCEPT_MSR        6
#define ANIMUS_INTERCEPT_PAUSE      7
#define ANIMUS_INTERCEPT_DR         8

// ---- Dirty page logging (PML) IOCTLs ----------------------------------------
#define ANIMUS_IOCTL_PML_ENABLE     ANIMUS_IOCTL(0x820)  // enable/disable PML tracking
#define ANIMUS_IOCTL_PML_DRAIN      ANIMUS_IOCTL(0x821)  // drain dirty GPA ring buffer

// ANIMUS_IOCTL_PML_ENABLE - input = AnimusPmlEnableIn; no output.
struct AnimusPmlEnableIn {
    u32 u32Enable;          // 1 = enable, 0 = disable
    u32 _pad;
};

// ANIMUS_IOCTL_PML_DRAIN - no input; output = AnimusPmlDrainOut.
// Returns up to ANIMUS_PML_DRAIN_MAX dirty GPAs. Call repeatedly until
// u32Count == 0 to drain the entire buffer.
#define ANIMUS_PML_DRAIN_MAX 256

struct AnimusPmlDrainOut {
    u32 u32Count;           // number of valid entries in aGpas[]
    u32 u32Overflows;       // how many GPAs were lost due to ring full
    u64 aGpas[ANIMUS_PML_DRAIN_MAX];
};

// ---- Per-MSR interception IOCTL -----------------------------------------------
#define ANIMUS_IOCTL_MSR_INTERCEPT  ANIMUS_IOCTL(0x830)

struct AnimusMsrInterceptIn {
    u32 u32Msr;             // MSR number (e.g. 0xC0000082 = IA32_LSTAR)
    u32 u32Flags;           // ANIMUS_MSR_READ, ANIMUS_MSR_WRITE, or both
};

#define ANIMUS_MSR_READ   (1u << 0)
#define ANIMUS_MSR_WRITE  (1u << 1)
#define ANIMUS_MSR_CLEAR  (1u << 2)  // clear intercept instead of set

// ---- CPUID filter IOCTL -------------------------------------------------------
#define ANIMUS_IOCTL_CPUID_FILTER   ANIMUS_IOCTL(0x831)

struct AnimusCpuidFilterIn {
    u32 u32Leaf;
    u32 u32Subleaf;         // 0xFFFFFFFF = any subleaf
    u32 u32Eax;
    u32 u32Ebx;
    u32 u32Ecx;
    u32 u32Edx;
    u32 u32Mask;            // ANIMUS_CPUID_MASK_* - which registers to override
    u32 _pad;
    u64 u64TargetPid;       // 0 = apply to every process; non-zero = scope to
                            // this PID (must already be tracked - see
                            // IOCTL_PROCESS_TRACK)
};

#define ANIMUS_CPUID_MASK_EAX (1u << 0)
#define ANIMUS_CPUID_MASK_EBX (1u << 1)
#define ANIMUS_CPUID_MASK_ECX (1u << 2)
#define ANIMUS_CPUID_MASK_EDX (1u << 3)

// ---- Read guest virtual memory ------------------------------------------------
#define ANIMUS_IOCTL_READ_GUEST_VIRT ANIMUS_IOCTL(0x840)

struct AnimusReadGuestVirtIn {
    u64 u64Cr3;             // guest CR3 (0 = use current guest CR3)
    u64 u64Va;              // guest virtual address to read
    u32 u32Size;            // bytes to read (max 4096)
    u32 _pad;
};

struct AnimusReadGuestVirtOut {
    u32 u32BytesRead;
    u32 _pad;
    u8  aData[4096];
};

// ---- Write guest virtual memory -----------------------------------------------
#define ANIMUS_IOCTL_WRITE_GUEST_VIRT ANIMUS_IOCTL(0x841)

struct AnimusWriteGuestVirtIn {
    u64 u64Cr3;             // guest CR3 (0 = use current guest CR3)
    u64 u64Va;              // guest virtual address to write
    u32 u32Size;            // bytes to write (max 4096)
    u32 _pad;
    u8  aData[4096];
};

// ---- KTRAP_FRAME retrieval ----------------------------------------------------
#define ANIMUS_IOCTL_GET_TRAP_FRAME ANIMUS_IOCTL(0x850)

struct AnimusGetTrapFrameIn {
    u32 u32VcpuIndex;       // which VCPU (0-based LP index)
    u32 _pad;
};

// Output: raw 0x190-byte KtrapFrame (defined in core/debug/ktrap_frame.hpp).
// Caller must provide a buffer of at least 0x190 bytes.

// ---- Hardware breakpoint management -------------------------------------------
#define ANIMUS_IOCTL_SET_HW_BP      ANIMUS_IOCTL(0x860)
#define ANIMUS_IOCTL_CLEAR_HW_BP    ANIMUS_IOCTL(0x861)
#define ANIMUS_IOCTL_LIST_HW_BP     ANIMUS_IOCTL(0x862)

// DR7 condition encoding (Intel SDM Vol 3B Table 17-2):
#define ANIMUS_BP_EXEC   0  // break on execution
#define ANIMUS_BP_WRITE  1  // break on data write
#define ANIMUS_BP_IO     2  // break on I/O (if CR4.DE)
#define ANIMUS_BP_RW     3  // break on data read/write

// DR7 length encoding:
#define ANIMUS_BP_LEN_1  0  // 1-byte
#define ANIMUS_BP_LEN_2  1  // 2-byte
#define ANIMUS_BP_LEN_8  2  // 8-byte (long mode)
#define ANIMUS_BP_LEN_4  3  // 4-byte

// Optional conditional-breakpoint expression (core/script/expr.hpp). Empty
// string = unconditional, today's behavior unchanged. When set, the #DB
// this breakpoint raises is evaluated against a snapshot of the guest's
// GPRs/RIP/RFLAGS (variable names: rax rbx rcx rdx rsi rdi rbp rsp r8-r15
// rip rflags) and only actually reaches the guest when the expression
// evaluates nonzero - same semantics as a conditional breakpoint in any
// user-mode debugger. A parse error always lets the #DB through (fail
// open) rather than silently dropping every hit because of a typo.
#define ANIMUS_IOCTL_BP_COND_MAX 256

struct AnimusSetHwBpIn {
    u32 u32Slot;            // DR register (0-3)
    u32 u32Condition;       // ANIMUS_BP_EXEC/WRITE/IO/RW
    u32 u32Length;          // ANIMUS_BP_LEN_*
    u32 u32VcpuIndex;       // target VCPU (0xFFFFFFFF = all)
    u64 u64Address;         // linear address for the breakpoint
    char acCondition[ANIMUS_IOCTL_BP_COND_MAX];  // "" = unconditional
};

struct AnimusClearHwBpIn {
    u32 u32Slot;            // DR register (0-3)
    u32 u32VcpuIndex;       // target VCPU (0xFFFFFFFF = all)
};

struct AnimusListHwBpIn {
    u32 u32VcpuIndex;       // which VCPU's DR0-3 table to report
    u32 _pad;
};

struct AnimusListHwBpOut {
    struct Entry {
        u64 u64Address;
        u32 u32Condition;
        u32 u32Length;
        u32 u32Enabled;       // 1 = active
        u32 u32HasCondition;  // 1 = acCondition below is non-empty
        char acCondition[ANIMUS_IOCTL_BP_COND_MAX];
    } aSlots[4];
};

// ---- Debugger break / continue ------------------------------------------------
#define ANIMUS_IOCTL_DEBUG_BREAK    ANIMUS_IOCTL(0x870)
#define ANIMUS_IOCTL_DEBUG_CONTINUE ANIMUS_IOCTL(0x871)
#define ANIMUS_IOCTL_DEBUG_STATUS   ANIMUS_IOCTL(0x872)

struct AnimusDebugStatusOut {
    u32 u32Broken;          // 1 = in break state
    u32 u32LpCount;
};

// ---- I/O port interception ---------------------------------------------------
#define ANIMUS_IOCTL_IO_PORT_INTERCEPT ANIMUS_IOCTL(0x890)

struct AnimusIoPortInterceptIn {
    u16 u16Port;            // I/O port number (0x0000 - 0xFFFF)
    u16 _pad0;
    u32 u32Enable;          // 1 = intercept, 0 = pass-through
};

// ---- Descriptor table register interception ----------------------------------
#define ANIMUS_IOCTL_DESC_TABLE_INTERCEPT ANIMUS_IOCTL(0x8A0)

#define ANIMUS_DESC_GDTR  0
#define ANIMUS_DESC_IDTR  1
#define ANIMUS_DESC_LDTR  2
#define ANIMUS_DESC_TR    3

struct AnimusDescTableInterceptIn {
    u32 u32Register;        // ANIMUS_DESC_GDTR/IDTR/LDTR/TR
    u32 u32Enable;          // 1 = intercept writes, 0 = pass-through
};

// ---- CR0/CR4 write interception -----------------------------------------------
#define ANIMUS_IOCTL_CR_WRITE_INTERCEPT ANIMUS_IOCTL(0x880)

struct AnimusCrWriteInterceptIn {
    u32 u32CrNum;           // 0 or 4
    u32 u32Enable;          // 1 = intercept all writes, 0 = pass-through
};

// ---- Guest call-stack walk -----------------------------------------------------
#define ANIMUS_IOCTL_WALK_CALLSTACK ANIMUS_IOCTL(0x8B0)

#define ANIMUS_CALLSTACK_MAX_FRAMES 64

struct AnimusWalkCallstackIn {
    u64 u64Cr3;             // guest CR3 (0 = use current guest CR3)
    u64 u64StackVa;         // starting guest virtual address (typically RSP)
    u32 u32FrameCount;      // number of qword slots to scan (max 64)
    u32 _pad;
};

struct AnimusWalkCallstackOut {
    u32 u32FrameCount;
    u32 _pad;
    struct Frame {
        u64 u64StackAddr;
        u64 u64Value;
        u32 u32StackAddrValid;  // 1 = stack slot was readable
        u32 u32LooksLikeCode;   // 1 = value is a canonical address in an executable page
    } aFrames[ANIMUS_CALLSTACK_MAX_FRAMES];
};

// ---- EFER.SCE syscall hook ------------------------------------------------------
#define ANIMUS_IOCTL_SYSCALL_HOOK_ENABLE  ANIMUS_IOCTL(0x8C0)
#define ANIMUS_IOCTL_SYSCALL_HOOK_DISABLE ANIMUS_IOCTL(0x8C1)
#define ANIMUS_IOCTL_SYSCALL_LOG_DRAIN    ANIMUS_IOCTL(0x8C2)

#define ANIMUS_SYSCALL_LOG_DRAIN_MAX 256

struct AnimusSyscallLogEntry {
    u64 u64SyscallNum;
    u64 u64CallerRip;
    u64 u64Pid;
    u32 u32CoreId;
    u32 _pad;
};

struct AnimusSyscallLogDrainOut {
    u32 u32Count;
    u32 u32Overflows;
    AnimusSyscallLogEntry aEntries[ANIMUS_SYSCALL_LOG_DRAIN_MAX];
};

// ---- Timing jitter (TSC timing normalisation) ------------------------------------
#define ANIMUS_IOCTL_TIMING_JITTER_SET ANIMUS_IOCTL(0x8C3)

struct AnimusTimingJitterIn {
    u32 u32Enabled;             // 0 = off, 1 = on
    u32 _pad;
    u64 u64CpuidAverage;        // mean TSC cost attributed to a CPUID exit
    u64 u64CpuidStandardDeviation;
    u64 u64TargetPid;           // 0 = every process; else only this PID
};

// ---- Syscall after-scrub (return-path output scrubbing) -----------------------
#define ANIMUS_AFTER_SCRUB_MAX_SYCALLS 8

#define ANIMUS_IOCTL_AFTER_SCRUB_SET  ANIMUS_IOCTL(0x8C4)
#define ANIMUS_IOCTL_AFTER_SCRUB_STATS ANIMUS_IOCTL(0x8C5)

// ANIMUS_IOCTL_AFTER_SCRUB_SET - caller configures the return-path scrub:
//   enabled       = 1 to arm the after-scrub (TF-forced SYSRET -> #DB -> scrub)
//   classMask     = bitmask over animus::emulate::ScrubClass
//   targetPid     = 0 = all processes; ~0 = process-finder registry set;
//                  else an explicit PID
//   scrubbedSyscalls[] = caller-chosen syscall-number set to scrub
struct AnimusAfterScrubSetIn {
    u32 u32Enabled;
    u32 u32ClassMask;
    u32 _pad;
    u64 u64TargetPid;
    u32 u32ScrubbedSyscallCount;
    u32 au32ScrubbedSyscalls[ANIMUS_AFTER_SCRUB_MAX_SYCALLS];
};

// ANIMUS_IOCTL_AFTER_SCRUB_STATS - scrub counters (armed / applied / dropped /
// failures) plus the caller-chosen scrub scope echo.
struct AnimusAfterScrubStatsOut {
    u32 u32Enabled;
    u32 u32ScrubbedSyscallCount;
    u64 u64Armed;
    u64 u64Applied;
    u64 u64Dropped;
    u64 u64Failures;
};

// ---- Optional evade (bypass) surface -------------------------------------------
#define ANIMUS_IOCTL_EVADE_SET   ANIMUS_IOCTL(0x8C6)
#define ANIMUS_IOCTL_EVADE_STATS ANIMUS_IOCTL(0x8C7)

// ANIMUS_IOCTL_EVADE_SET - caller configures the optional bypass layer:
//   enabled        = 1 to arm the bypass (activation-leaf handshake +
//                    bypass-magic hijack + caller-registered fake identity)
//   u64ActivationLeaf / u64BypassMagic = caller-chosen constants
//   u64TargetPid  = 0 = all processes; ~0 = process-finder registry set; else pid
//   fake*          = caller-registered fake CPUID identity (mask + leaf/subleaf +
//                    EAX/EBX/ECX/EDX) applied to armed bypass targets
struct AnimusEvadeSetIn {
    u32 u32Enabled;
    u32 u32FakeMask;
    u32 u32FakeLeaf;
    u32 u32FakeSubleaf;
    u32 u32FakeEax;
    u32 u32FakeEbx;
    u32 u32FakeEcx;
    u32 u32FakeEdx;
    u32 _pad;
    u64 u64ActivationLeaf;
    u64 u64BypassMagic;
    u64 u64TargetPid;
};

// ANIMUS_IOCTL_EVADE_STATS - evade counters (armed / hijacked / rejected).
struct AnimusEvadeStatsOut {
    u32 u32Enabled;
    u64 u64Arms;
    u64 u64Hijacks;
    u64 u64Rejected;
};

// ---- Optional SMBIOS/WMI hardware-identity spoof -------------------------------
// Kept in lockstep with animus::spoof::ANIMUS_SMBIOS_MAX_{STRINGS,STR_CHARS}
// by a static_assert in driver/device.cpp (the module header owns the real
// constants; these mirror them for the user-mode ABI).
#define ANIMUS_IOCTL_SMBIOS_STRINGS   4
#define ANIMUS_IOCTL_SMBIOS_STR_CHARS 32

#define ANIMUS_IOCTL_SMBIOSWMI_SET   ANIMUS_IOCTL(0x8C8)
#define ANIMUS_IOCTL_SMBIOSWMI_STATS ANIMUS_IOCTL(0x8C9)

// ANIMUS_IOCTL_SMBIOSWMI_SET - caller configures the optional identity layer:
//   enabled        = 1 to arm the one-shot SMBIOS Type 1 string patch
//   fieldMask      = bit0=Manufacturer bit1=Product bit2=Version bit3=Serial
//   strCount       = populated aacStrings entries (0..ANIMUS_IOCTL_SMBIOS_STRINGS)
//   activationLeaf = CPUID leaf that triggers the patch (0 = no leaf gate)
//   targetPid      = 0 = all processes; ~0 = process-finder registry set; else pid
struct AnimusSmbiosWmiSetIn {
    u32  u32Enabled;
    u32  u32FieldMask;
    u32  u32StrCount;
    u32  _pad0;
    u64  u64ActivationLeaf;
    u64  u64TargetPid;
    char aacStrings[ANIMUS_IOCTL_SMBIOS_STRINGS][ANIMUS_IOCTL_SMBIOS_STR_CHARS];
};

// ANIMUS_IOCTL_SMBIOSWMI_STATS - identity-layer counters + one-shot state.
struct AnimusSmbiosWmiStatsOut {
    u32 u32Enabled;
    u32 u32ArmedNow;
    u64 u64Arms;
    u64 u64Rejected;
};

// ---- Optional serial transport (polled 16550 UART logger) ----------------------
#define ANIMUS_IOCTL_SERIAL_WRITE_MAX 128

#define ANIMUS_IOCTL_SERIAL_SET   ANIMUS_IOCTL(0x8E0)
#define ANIMUS_IOCTL_SERIAL_STATS ANIMUS_IOCTL(0x8E1)
#define ANIMUS_IOCTL_SERIAL_WRITE ANIMUS_IOCTL(0x8E2)

// ANIMUS_IOCTL_SERIAL_SET - caller configures the UART:
//   enabled      = 1 to initialise the port (IER=0, divisor, 8N1, FIFO)
//   mirrorCodex  = 1 to forward every codex record to the UART
//   portBase     = 16550 register base (0x3F8 = COM1, 0x2F8 = COM2, ...)
//   divisor      = baud divisor (1 = 115200 @ 1.8432 MHz)
struct AnimusSerialSetIn {
    u32 u32Enabled;
    u32 u32MirrorCodex;
    u32 u32PortBase;
    u32 u32Divisor;
};

// ANIMUS_IOCTL_SERIAL_STATS - transport counters + port echo.
struct AnimusSerialStatsOut {
    u32 u32Enabled;
    u32 u32PortBase;
    u64 u64Writes;
    u64 u64Drops;
};

// ANIMUS_IOCTL_SERIAL_WRITE - write one caller-supplied line to the UART.
struct AnimusSerialWriteIn {
    u32  u32Len;
    char szText[ANIMUS_IOCTL_SERIAL_WRITE_MAX];
};

// ---- Optional script/expression core -------------------------------------------
#define ANIMUS_IOCTL_EXPR_MAX      256
#define ANIMUS_IOCTL_EXPR_MAX_VARS 8
#define ANIMUS_IOCTL_EXPR_MAX_NAME 16

#define ANIMUS_IOCTL_EXPR_EVAL ANIMUS_IOCTL(0x8E3)

struct AnimusExprVarIn {
    char aName[ANIMUS_IOCTL_EXPR_MAX_NAME];
    u64  u64Value;
};

// ANIMUS_IOCTL_EXPR_EVAL - evaluate one bounded integer expression against
// the caller's variable table (no allocation, no loops, no side effects).
struct AnimusExprEvalIn {
    char szExpr[ANIMUS_IOCTL_EXPR_MAX];
    u32  u32VarCount;
    u32  _pad;
    AnimusExprVarIn aVars[ANIMUS_IOCTL_EXPR_MAX_VARS];
};

struct AnimusExprEvalOut {
    u32 u32Valid;
    u32 u32ErrorPos;
    u64 u64Value;
};

// ---- Optional instruction decoder (conservative x86-64 length/mnemonic) --------
#define ANIMUS_IOCTL_INSN_MAX_BYTES 15
#define ANIMUS_IOCTL_INSN_MNEMONIC  16

#define ANIMUS_IOCTL_INSN_DECODE ANIMUS_IOCTL(0x8E4)

// ANIMUS_IOCTL_INSN_DECODE - decode up to 15 caller-supplied bytes. Unknown
// or truncated encodings return valid = 0 rather than a guessed length.
struct AnimusInsnDecodeIn {
    u32 u32Length;
    u32 _pad;
    u8  au8Bytes[ANIMUS_IOCTL_INSN_MAX_BYTES];
};

struct AnimusInsnDecodeOut {
    u32 u32Valid;
    u32 u32MnemonicKnown;
    u32 u32HasModRm;
    u32 u32Relative;
    u32 u32LockPrefix;
    u32 u32Rep;
    u32 u32Repne;
    u32 u32RexW;
    u32 u32Operand16;
    u32 u32Address32;
    u32 u32Length;
    u32 u32OpcodeMap;
    u32 u32Opcode;
    u32 u32ModRm;
    u32 u32Rex;
    u32 _pad;
    u64 u64Rel;
    char aMnemonic[ANIMUS_IOCTL_INSN_MNEMONIC];
};

// ---- Optional IDT guard --------------------------------------------------------
#define ANIMUS_IOCTL_IDT_MAX_ENTRIES 256
#define ANIMUS_IOCTL_IDT_MAX_PAGES   2

#define ANIMUS_IDT_LIDT_ALLOW 0
#define ANIMUS_IDT_LIDT_LOG   1
#define ANIMUS_IDT_LIDT_DENY  2

#define ANIMUS_IOCTL_IDT_GUARD_SET ANIMUS_IOCTL(0x8E5)
#define ANIMUS_IOCTL_IDT_QUERY     ANIMUS_IOCTL(0x8E6)
#define ANIMUS_IOCTL_IDT_VERIFY    ANIMUS_IOCTL(0x8E7)

// ANIMUS_IOCTL_IDT_GUARD_SET - configure the optional IDT guard:
//   enabled      = 1 to snapshot the current processor's IDT and arm
//   protectPages = 0..ANIMUS_IOCTL_IDT_MAX_PAGES descriptor pages to mark RX
//   repair       = 1 to restore snapshot gates after a guest write
//   lidtPolicy   = ANIMUS_IDT_LIDT_ALLOW/LOG/DENY (LOG/DENY are VMX-only)
//   targetPid    = 0 = all processes; ~0 = registry set; else pid
struct AnimusIdtGuardSetIn {
    u32 u32Enabled;
    u32 u32ProtectPages;
    u32 u32Repair;
    u32 u32LidtPolicy;
    u64 u64TargetPid;
};

struct AnimusIdtEntryOut {
    u64 u64Offset;
    u64 u64RawLow;
    u64 u64RawHigh;
    u16 u16Selector;
    u8  u8Ist;
    u8  u8Type;
    u8  u8Dpl;
    u8  u8Present;
    u16 _pad;
};

// ANIMUS_IOCTL_IDT_QUERY - stored snapshot + guard state/counters.
struct AnimusIdtQueryOut {
    u32 u32Enabled;
    u32 u32ProtectPages;
    u32 u32Repair;
    u32 u32LidtPolicy;
    u32 u32Valid;
    u32 u32Count;
    u32 u32LidtGate;
    u32 _pad0;
    u64 u64Base;
    u64 u64TargetPid;
    u16 u16Limit;
    u16 _pad1;
    u32 _pad2;
    u64 u64Violations;
    u64 u64Repairs;
    u64 u64LidtAllowed;
    u64 u64LidtLogged;
    u64 u64LidtDenied;
    u64 u64Recaptures;
    AnimusIdtEntryOut aEntries[ANIMUS_IOCTL_IDT_MAX_ENTRIES];
};

// ANIMUS_IOCTL_IDT_VERIFY - compare the live IDT to the snapshot; with
// restore = 1, write the snapshot descriptors back when base/limit match.
struct AnimusIdtVerifyIn {
    u32 u32Restore;
    u32 _pad;
};

struct AnimusIdtVerifyOut {
    u32 u32Valid;
    u32 u32BaseChanged;
    u32 u32Changed;
    u32 u32Restored;
    u32 u32Compared;
    u32 u32FirstVector;
    u64 u64SnapshotBase;
    u64 u64CurrentBase;
    u16 u16SnapshotLimit;
    u16 u16CurrentLimit;
    u16 u16SnapshotCount;
    u16 u16CurrentCount;
};

// ---- Process finder -------------------------------------------------------------
#define ANIMUS_IOCTL_PROCESS_TRACK   ANIMUS_IOCTL(0x8D0)
#define ANIMUS_IOCTL_PROCESS_UNTRACK ANIMUS_IOCTL(0x8D1)
#define ANIMUS_IOCTL_PROCESS_LIST    ANIMUS_IOCTL(0x8D2)
#define ANIMUS_PROCESS_LIST_MAX      16

struct AnimusProcessTrackIn {
    u64 u64Pid;
};

// ANIMUS_IOCTL_PROCESS_LIST - tracked set (pid, resolved CR3, resolved flag).
struct AnimusProcessEntryOut {
    u64 u64Pid;
    u64 u64Cr3;
    u32 u32Resolved;
    u32 _pad;
};

struct AnimusProcessListOut {
    u32 u32Count;
    u32 _pad;
    AnimusProcessEntryOut aEntries[ANIMUS_PROCESS_LIST_MAX];
};

// ---- Process create/exit/image-load events (TUI auto-escalate) ---------------
#define ANIMUS_IOCTL_PROCESS_EVENTS_DRAIN ANIMUS_IOCTL(0x8EF)
#define ANIMUS_PROC_EVENT_CREATE          1
#define ANIMUS_PROC_EVENT_EXIT            2
#define ANIMUS_PROC_EVENT_IMAGE_LOAD      3
#define ANIMUS_PROCESS_EVENT_MAX          64

struct AnimusProcessEventOut {
    u64 u64Pid;
    u64 u64ParentPid;   // CREATE only; 0 otherwise
    u32 u32Type;        // ANIMUS_PROC_EVENT_*
    u32 bIsAnimusDll;   // IMAGE_LOAD only; 0 otherwise
};

struct AnimusProcessEventDrainOut {
    u32 u32Count;
    u32 _pad;
    AnimusProcessEventOut aEntries[ANIMUS_PROCESS_EVENT_MAX];
};

// ---- Driver self-test ------------------------------------------------------------
#define ANIMUS_IOCTL_SELFTEST   ANIMUS_IOCTL(0x8E8)
#define ANIMUS_SELFTEST_DECODER    0x00000001
#define ANIMUS_SELFTEST_EXPR       0x00000002
#define ANIMUS_SELFTEST_SHAPESHIFT 0x00000004
// Real hardware checks (CPU probe, enable/disable cycle, EPT/NPT build,
// live shadow-hook/hypercall - see core/selftest/hw_validate.*). Has real,
// brief hardware side effects, so NOT folded into ANIMUS_SELFTEST_ALL.
#define ANIMUS_SELFTEST_HARDWARE  0x00000008
#define ANIMUS_SELFTEST_ALL        (ANIMUS_SELFTEST_DECODER | ANIMUS_SELFTEST_EXPR | \
                                    ANIMUS_SELFTEST_SHAPESHIFT)
#define ANIMUS_SELFTEST_STR     64

// ANIMUS_IOCTL_SELFTEST - run the driver-side checks on this LP and report.
// u32Mask = 0 runs every test; aFirstFailure carries the first failing
// check's name (empty when all pass).
struct AnimusSelfTestIn {
    u32 u32Mask;
    u32 _pad;
};

struct AnimusSelfTestOut {
    u32  u32Passed;
    u32  u32Failed;
    char aFirstFailure[ANIMUS_SELFTEST_STR];
    // Appended, not inserted - keeps the layout additive for old callers.
    u32  u32Skipped;
    u32  _pad;
};

// ---- Optional exit-trace ring ------------------------------------------------------
#define ANIMUS_IOCTL_EXIT_TRACE_SET   ANIMUS_IOCTL(0x8E9)
#define ANIMUS_IOCTL_EXIT_TRACE_DRAIN ANIMUS_IOCTL(0x8EA)
#define ANIMUS_EXIT_TRACE_MAX         256

#define ANIMUS_TRACE_VMX 1
#define ANIMUS_TRACE_SVM 2

// ANIMUS_IOCTL_EXIT_TRACE_SET - enable/disable the trace ring and set the scope.
//   enabled     = 0/1
//   targetPid   = 0 = all processes; ~0 = process-finder registry; else pid
struct AnimusExitTraceSetIn {
    u32 u32Enabled;
    u32 _pad;
    u64 u64TargetPid;
};

struct AnimusExitTraceEntryOut {
    u64 u64Tsc;
    u64 u64Rip;
    u64 u64Cr3;
    u64 u64Pid;
    u32 u32CoreId;
    u32 u32Vendor;     // ANIMUS_TRACE_VMX / ANIMUS_TRACE_SVM
    u32 u32Reason;     // raw VMX exit reason or raw SVM VMEXIT_* code
    u32 _pad;
};

// ANIMUS_IOCTL_EXIT_TRACE_DRAIN - drain and discard buffered entries.
struct AnimusExitTraceDrainOut {
    u32 u32Count;
    u32 u32Overflows;  // records dropped because the ring was full
    u64 u64Written;    // total records recorded since boot
    AnimusExitTraceEntryOut aEntries[ANIMUS_EXIT_TRACE_MAX];
};

// ANIMUS_IOCTL_EXIT_TRACE_STATS - read config + counters without draining.
#define ANIMUS_IOCTL_EXIT_TRACE_STATS ANIMUS_IOCTL(0x8EB)

struct AnimusExitTraceStatsOut {
    u32 u32Enabled;
    u32 u32Overflows;
    u64 u64TargetPid;
    u64 u64Written;
};

// ---- Shapeshift configuration -------------------------------------------------
// The kernel-side Shapeshift module already implements CPUID/CR/DR shadows and
// three TSC modes, but had no caller: its config stayed at the Init() default.
// This IOCTL feeds that config. Call before START: VMX's TSC multiplier and
// both vendors' CR masks/read shadows are written in Setup_Vcpu, so changing
// those fields on a running VM would leave hardware state inconsistent with
// the software path. The driver rejects the IOCTL while running.
#define ANIMUS_IOCTL_SHAPESHIFT_SET ANIMUS_IOCTL(0x8EC)

#define ANIMUS_SHAPE_ACTIVE             (1u << 0)
#define ANIMUS_SHAPE_CPUID_HV           (1u << 1)
#define ANIMUS_SHAPE_CPUID_VENDOR       (1u << 2)
#define ANIMUS_SHAPE_CPUID_VMXSVM       (1u << 3)
#define ANIMUS_SHAPE_CPUID_CLAMP        (1u << 4)
#define ANIMUS_SHAPE_CPUID_DEBUG        (1u << 5)
#define ANIMUS_SHAPE_CPUID_PERFMON      (1u << 6)
#define ANIMUS_SHAPE_CPUID_ZERO_HV_RANGE (1u << 7)
#define ANIMUS_SHAPE_CR_SHADOW          (1u << 8)
#define ANIMUS_SHAPE_DR_SHADOW          (1u << 9)

// Matches spoof::TscMode (PASSTHROUGH / OFFSET / SCALE).
#define ANIMUS_TSC_PASSTHROUGH 0u
#define ANIMUS_TSC_OFFSET      1u
#define ANIMUS_TSC_SCALE       2u

// au64Cr  = { CR0 shadow, CR0 host mask, CR4 shadow, CR4 host mask }
// au64Dr  = { DR0..DR3 shadows, DR6 shadow, DR7 shadow }
struct AnimusShapeshiftSetIn {
    u32 u32Flags;
    u32 u32TscMode;
    u32 u32MaxBasicLeaf;
    u32 u32MaxExtLeaf;
    i64 i64TscOffset;
    u64 u64TscScaleMul;   // Q48 ratio; 1ull << 48 == 1.0x
    u64 au64Cr[4];
    u64 au64Dr[6];
};

// ---- Single-step / GDB stub stop-event wait ------------------------------------
// Single-step only runs a halted LP - IOCTL_DEBUG_BREAK (or a prior step/stop)
// must have put it there first.
#define ANIMUS_IOCTL_SINGLE_STEP ANIMUS_IOCTL(0x8ED)

struct AnimusSingleStepIn {
    u32 u32VcpuIndex;
    u32 _pad;
};

// ANIMUS_IOCTL_WAIT_EVENT blocks the calling thread (PASSIVE_LEVEL, the IOCTL
// dispatch thread itself) until Break_All() or a single-step's #DB reports a
// stop, or u32TimeoutMs elapses (0 = wait forever). u64Rip/u64Cr3 are only
// meaningful for STOP_REASON_SINGLE_STEP - a manual break doesn't know which
// LP will actually land where; follow up with GET_TRAP_FRAME.
#define ANIMUS_IOCTL_WAIT_EVENT ANIMUS_IOCTL(0x8EE)

#define ANIMUS_STOP_REASON_NONE        0
#define ANIMUS_STOP_REASON_MANUAL      1
#define ANIMUS_STOP_REASON_SINGLE_STEP 2

struct AnimusWaitEventIn {
    u32 u32TimeoutMs;
    u32 _pad;
};

struct AnimusWaitEventOut {
    u32 u32TimedOut;
    u32 u32CoreId;
    u32 u32Reason;      // ANIMUS_STOP_REASON_*
    u32 _pad;
    u64 u64Rip;
    u64 u64Cr3;
};

// ---- Extended page hook (kind-aware: shadow content or CPL-gated exec) --------
// ANIMUS_IOCTL_HOOK_ADD only ever called Set_Page_Permissions - a single
// page's R/W/X bits, no content to swap. This is the richer install path
// for hook::HookManager::Add_Shadow_Hook/Add_Mode_Exec_Hook (see
// core/hook/hook.hpp's HookKind for what each kind actually does).
#define ANIMUS_IOCTL_HOOK_ADD_EX ANIMUS_IOCTL(0x8F0)

#define ANIMUS_HOOK_KIND_EXEC             0
#define ANIMUS_HOOK_KIND_WRITE_SHADOW     1
#define ANIMUS_HOOK_KIND_READ_SHADOW      2
#define ANIMUS_HOOK_KIND_MBEC_KERNEL_EXEC 3
#define ANIMUS_HOOK_KIND_MBEC_USER_EXEC   4

#define ANIMUS_HOOK_CONTENT_SIZE 4096

// aContent is the decoy/patch page content for EXEC/WRITE_SHADOW/
// READ_SHADOW - ignored for the two MBEC_* kinds, which gate execute by
// CPL on the one real page instead of swapping content (see HookKind).
struct AnimusHookAddExIn {
    u64 u64GpaTarget;
    u32 u32Kind;          // ANIMUS_HOOK_KIND_*
    u32 _pad;
    u8  aContent[ANIMUS_HOOK_CONTENT_SIZE];
};

// ---- Per-core debug status / continue (GDB multi-thread support) -------------
// ANIMUS_IOCTL_DEBUG_STATUS only ever reported whether the system as a
// whole is broken, not which individual LPs are halted right now - no way
// to answer GDB's qfThreadInfo/'T' ("is thread N stopped?") honestly.
// ANIMUS_IOCTL_DEBUG_CONTINUE only ever resumed every halted LP at once -
// no way to implement GDB's `vCont;c:tid` (resume exactly one thread,
// leave the rest halted). Both are additive: existing DEBUG_STATUS/
// DEBUG_CONTINUE callers are unaffected.
#define ANIMUS_IOCTL_DEBUG_CORE_STATUS   ANIMUS_IOCTL(0x8F1)
#define ANIMUS_IOCTL_DEBUG_CONTINUE_ONE  ANIMUS_IOCTL(0x8F2)

// Mirrors core/debug/debug_state.hpp's MAX_LP_COUNT - that header is
// ntddk.h-gated kernel-only, so this is its own copy; kept in lockstep by
// a static_assert in driver/device.cpp.
#define ANIMUS_DEBUG_MAX_LP 256

struct AnimusDebugCoreStatusOut {
    u32 u32LpCount;
    u32 _pad;
    u32 au32Halted[ANIMUS_DEBUG_MAX_LP];   // 1 = this LP is currently halted
};

struct AnimusDebugContinueOneIn {
    u32 u32VcpuIndex;
    u32 _pad;
};

// ---- Bytecode DSL (Track 4C) ------------------------------------------------
// Install a compiled bytecode program into a trigger slot on the driver
// side. The program runs inside the exit handler whenever the trigger
// fires (hook hit, hwbp hit, specific exit reason). The result of RET
// (nonzero = "pass event to user mode", zero = "swallow silently") is
// used as a lightweight filter to reduce IOCTL round-trips for high-
// frequency events the caller only wants a subset of.
#define ANIMUS_IOCTL_BYTECODE_INSTALL ANIMUS_IOCTL(0x8F3)

#define ANIMUS_BYTECODE_MAX_PROGRAM 4096

#define ANIMUS_BYTECODE_TRIGGER_HOOK    0   // fires on hook-id match
#define ANIMUS_BYTECODE_TRIGGER_HWBP    1   // fires on hw breakpoint slot match
#define ANIMUS_BYTECODE_TRIGGER_EXIT    2   // fires on raw exit-reason match

struct AnimusBytecodeInstallIn {
    u32 u32TriggerKind;        // ANIMUS_BYTECODE_TRIGGER_*
    u32 u32TriggerParam;       // hook-id / hwbp-slot / exit-reason value
    u32 u32ProgramSize;        // bytes of aProgram actually used
    u32 _pad;
    u8  aProgram[ANIMUS_BYTECODE_MAX_PROGRAM];
};
