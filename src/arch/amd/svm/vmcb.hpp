// SPDX-License-Identifier: MIT
//
// AMD VMCB (Virtual Machine Control Block) layout.
//
// A VMCB is a 4 KiB page accessed DIRECTLY by software (unlike Intel VMCS).
//
//   Control area  [0x000 - 0x3FF]  intercept bitmaps, ASID, NPT, exit info
//   State save    [0x400 - 0xBFF]  guest register state
//   Reserved      [0xC00 - 0xFFF]
//
// Source: AMD APM Vol 2 Appendix B. All fields laid out without hidden padding
// using MSVC/WDK #pragma pack(push, 1) to match the hardware spec exactly.
#pragma once

#include "../../../shared/types.hpp"

#pragma pack(push, 1)

namespace animus::amd {

// Segment register as saved in the VMCB state save area.
struct VmcbSeg {
    u16 u16Selector;
    u16 u16Attrib;   // descriptor attribute bits
    u32 u32Limit;
    u64 u64Base;
};
static_assert(sizeof(VmcbSeg) == 16);

// VMCB control area (1024 bytes).
// Software fills this before VMRUN; processor updates exit fields on VMEXIT.
struct VmcbControlArea {
    u16 u16InterceptCrRead;      // 0x000 bit N = intercept CR-N read
    u16 u16InterceptCrWrite;     // 0x002 bit N = intercept CR-N write
    u16 u16InterceptDrRead;      // 0x004
    u16 u16InterceptDrWrite;     // 0x006
    u32 u32InterceptExceptions;  // 0x008 bit N = intercept exception #N
    u32 u32Intercept1;           // 0x00C INTR, NMI, SMI, INIT, VINTR, ...
    u32 u32Intercept2;           // 0x010 VMRUN, VMMCALL, VMLOAD, VMSAVE, ...
    u32 u32Intercept3;           // 0x014 newer CPU intercept vector
    u8  _pad0[4];                // 0x018
    u8  u8PauseFilterThresh;     // 0x01C
    u8  _pad1;                   // 0x01D
    u16 u16PauseFilter;          // 0x01E pause filter repeat count
    u64 u64IopmBase;             // 0x020 physical addr of I/O permissions map
    u64 u64MsrpmBase;            // 0x028 physical addr of MSR permissions map
    u64 u64TscOffset;            // 0x030 guest TSC = RDTSC + u64TscOffset
    u32 u32Asid;                 // 0x038 address space ID (must be != 0)
    u32 u32TlbControl;           // 0x03C flush behaviour on VMRUN
    u64 u64VInterrupt;           // 0x040 virtual interrupt info
    u64 u64InterruptShadow;      // 0x048 interrupt shadow state
    u64 u64ExitCode;             // 0x050 VMEXIT_* reason code
    u64 u64ExitInfo1;            // 0x058 exit-code-specific info
    u64 u64ExitInfo2;            // 0x060 exit-code-specific info
    u64 u64ExitIntInfo;          // 0x068 event that caused the exit
    u64 u64NpEnable;             // 0x070 bit 0 = enable nested paging
    u64 u64AvicApicBar;          // 0x078 AVIC APIC BAR address
    u64 u64GhcbPhysAddr;         // 0x080 guest hypervisor comm block
    u64 u64EventInject;          // 0x088 event to inject on next VMRUN
    u64 u64NCr3;                 // 0x090 nested page table base (physical)
    u64 u64LbrVirt;              // 0x098 LBR virtualisation
    u64 u64VmcbCleanBits;        // 0x0A0 clean fields hint (avoid redundant loads)
    u64 u64NextRip;              // 0x0A8 RIP of next sequential instruction
    u8  u8FetchedInsLen;         // 0x0B0 bytes in aFetchedIns
    u8  aFetchedIns[15];         // 0x0B1 up to 15 instruction bytes at exit
    u8  _pad2[0x400 - 0x0C0];    // 0x0C0 pad to 1 KiB
};
static_assert(sizeof(VmcbControlArea) == 0x400);

// VMCB state save area (2048 bytes).
// Contains all guest segment, control, and general-purpose register state.
struct VmcbStateSave {
    // Segment descriptors (each 16 bytes = selector + attrib + limit + base)
    VmcbSeg oEs;             // 0x000 (VMCB-abs 0x400)
    VmcbSeg oCs;             // 0x010
    VmcbSeg oSs;             // 0x020
    VmcbSeg oDs;             // 0x030
    VmcbSeg oFs;             // 0x040
    VmcbSeg oGs;             // 0x050
    VmcbSeg oGdtr;           // 0x060
    VmcbSeg oLdtr;           // 0x070
    VmcbSeg oIdtr;           // 0x080
    VmcbSeg oTr;             // 0x090
    u8  _pad0[0x0C8 - 0x0A0]; // 0x0A0 reserved
    u64 u64Cstar;            // 0x0C8 CSTAR MSR
    u64 u64Efer;             // 0x0D0 EFER (must have SVME set on VMRUN)
    u8  _pad1[0x148 - 0x0D8]; // 0x0D8 reserved
    u64 u64Cr4;              // 0x148
    u64 u64Cr3;              // 0x150
    u64 u64Cr0;              // 0x158
    u64 u64Dr7;              // 0x160
    u64 u64Dr6;              // 0x168
    u64 u64Rflags;           // 0x170
    u64 u64Rip;              // 0x178
    u8  _pad2[0x1D8 - 0x180]; // 0x180 reserved
    u64 u64Rsp;              // 0x1D8
    u8  _pad3[0x1F8 - 0x1E0]; // 0x1E0 CET / SSP
    u64 u64Rax;              // 0x1F8
    u64 u64Star;             // 0x200
    u64 u64Lstar;            // 0x208
    u64 u64Cstar2;           // 0x210 (also CSTAR, AMD has it twice)
    u64 u64Sfmask;           // 0x218
    u64 u64KernGsBase;       // 0x220
    u64 u64SysenterCs;       // 0x228
    u64 u64SysenterEsp;      // 0x230
    u64 u64SysenterEip;      // 0x238
    u64 u64Cr2;              // 0x240
    u8  _pad4[0x268 - 0x248]; // 0x248 reserved
    u64 u64GuestPat;         // 0x268
    u64 u64DbgCtl;           // 0x270
    u64 u64BranchFromIp;     // 0x278
    u64 u64BranchToIp;       // 0x280
    u64 u64LastExcpFrom;     // 0x288
    u64 u64LastExcpTo;       // 0x290
    u8  _pad5[0x800 - 0x298]; // 0x298 pad to 2 KiB
};
static_assert(sizeof(VmcbStateSave) == 0x800);

// Full 4 KiB VMCB.
struct Vmcb {
    VmcbControlArea oControl;       // 0x000 - 0x3FF
    VmcbStateSave   oSave;          // 0x400 - 0xBFF
    u8              _pad[0x400];    // 0xC00 - 0xFFF (reserved)
};
static_assert(sizeof(Vmcb) == 4096, "Vmcb must be exactly 4 KiB");

// AMD SVM host save area: 4 KiB page where the CPU saves host state on VMRUN
// and restores it on VMEXIT. Physical address written to MSR_VM_HSAVE_PA.
// Layout is entirely processor-defined; software allocates and never reads it.
struct SvmHostSaveArea {
    u8 aOpaque[4096];
};
static_assert(sizeof(SvmHostSaveArea) == 4096);

} // namespace animus::amd

#pragma pack(pop)
