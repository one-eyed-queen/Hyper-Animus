// SPDX-License-Identifier: MIT
//
// KTRAP_FRAME reconstruction from VM-exit guest state.
//
// Windows uses KTRAP_FRAME as the canonical register-save layout for
// kernel-mode exceptions and interrupts. Debuggers (WinDbg, kd) expect
// this format when displaying stack traces. This utility converts the
// guest register state captured at VM-exit time into a KTRAP_FRAME so
// user-mode tooling can present HyperDbg-style stack views.
//
// Layout source: Windows x86-64 public symbols (ntoskrnl!_KTRAP_FRAME).
// Total size: 0x190 bytes.
#pragma once

#include "../../shared/types.hpp"

namespace animus::debug {

struct M128A {
    u64 u64Low;
    u64 u64High;
};

#pragma pack(push, 1)
struct KtrapFrame {
    // 0x000 - Home space
    u64 P1Home;
    u64 P2Home;
    u64 P3Home;
    u64 P4Home;
    u64 P5;

    // 0x028 - Mode / interrupt info
    u8  PreviousMode;
    u8  PreviousIrql;
    u8  FaultIndicator;
    u8  ExceptionActive;
    u32 MxCsr;

    // 0x030 - Volatile GPRs
    u64 Rax;
    u64 Rcx;
    u64 Rdx;
    u64 R8;
    u64 R9;
    u64 R10;
    u64 R11;

    // 0x068 - GS base / swap
    u64 GsBase;

    // 0x070 - Volatile XMM
    M128A Xmm0;
    M128A Xmm1;
    M128A Xmm2;
    M128A Xmm3;
    M128A Xmm4;
    M128A Xmm5;

    // 0x0D0 - Fault address
    u64 FaultAddress;

    // 0x0D8 - Debug registers
    u64 Dr0;
    u64 Dr1;
    u64 Dr2;
    u64 Dr3;
    u64 Dr6;
    u64 Dr7;

    // 0x108 - Debug control / LBR
    u64 DebugControl;
    u64 LastBranchToRip;
    u64 LastBranchFromRip;
    u64 LastExceptionToRip;
    u64 LastExceptionFromRip;

    // 0x130 - Segment selectors
    u16 SegDs;
    u16 SegEs;
    u16 SegFs;
    u16 SegGs;

    // 0x138 - Trap frame linkage
    u64 TrapFrame;

    // 0x140 - Non-volatile GPRs
    u64 Rbx;
    u64 Rdi;
    u64 Rsi;

    // 0x158 - Return context
    u64 Rbp;
    u64 ErrorCode;
    u64 Rip;
    u16 SegCs;
    u8  Fill0;
    u8  Logging;
    u16 Fill1[2];
    u32 EFlags;
    u32 Fill2;
    u64 Rsp;
    u16 SegSs;
    u16 Fill3;
    u32 Fill4;
};
#pragma pack(pop)

static_assert(sizeof(KtrapFrame) == 0x190,
              "KtrapFrame must be 0x190 bytes (Windows x86-64 layout)");

// Guest register state captured at VM-exit, vendor-neutral.
struct GuestRegs {
    u64 u64Rax, u64Rbx, u64Rcx, u64Rdx;
    u64 u64Rsi, u64Rdi, u64Rbp, u64Rsp;
    u64 u64R8,  u64R9,  u64R10, u64R11;
    u64 u64R12, u64R13, u64R14, u64R15;
    u64 u64Rip, u64Rflags;
    u16 u16Cs, u16Ss, u16Ds, u16Es, u16Fs, u16Gs;
    u64 u64Cr3;
    u64 u64Dr0, u64Dr1, u64Dr2, u64Dr3, u64Dr6, u64Dr7;
    u64 u64GsBase, u64FsBase;
    u64 u64DebugCtl;
};

inline void Build_Trap_Frame(KtrapFrame& rFrame, const GuestRegs& rRegs) {
    // Zero everything so padding / fill / unused fields are clean.
    auto* pBytes = reinterpret_cast<unsigned char*>(&rFrame);
    for (unsigned i = 0; i < sizeof(KtrapFrame); ++i)
        pBytes[i] = 0;

    // Mode / status
    rFrame.PreviousMode   = 0;       // kernel mode
    rFrame.ExceptionActive = 1;
    rFrame.MxCsr          = 0x1F80;  // SSE default

    // Volatile GPRs
    rFrame.Rax = rRegs.u64Rax;
    rFrame.Rcx = rRegs.u64Rcx;
    rFrame.Rdx = rRegs.u64Rdx;
    rFrame.R8  = rRegs.u64R8;
    rFrame.R9  = rRegs.u64R9;
    rFrame.R10 = rRegs.u64R10;
    rFrame.R11 = rRegs.u64R11;

    // GS base
    rFrame.GsBase = rRegs.u64GsBase;

    // Debug registers
    rFrame.Dr0 = rRegs.u64Dr0;
    rFrame.Dr1 = rRegs.u64Dr1;
    rFrame.Dr2 = rRegs.u64Dr2;
    rFrame.Dr3 = rRegs.u64Dr3;
    rFrame.Dr6 = rRegs.u64Dr6;
    rFrame.Dr7 = rRegs.u64Dr7;

    // Debug control / LBR
    rFrame.DebugControl = rRegs.u64DebugCtl;

    // Segment selectors
    rFrame.SegDs = rRegs.u16Ds;
    rFrame.SegEs = rRegs.u16Es;
    rFrame.SegFs = rRegs.u16Fs;
    rFrame.SegGs = rRegs.u16Gs;

    // Non-volatile GPRs
    rFrame.Rbx = rRegs.u64Rbx;
    rFrame.Rdi = rRegs.u64Rdi;
    rFrame.Rsi = rRegs.u64Rsi;

    // Return context
    rFrame.Rbp    = rRegs.u64Rbp;
    rFrame.Rip    = rRegs.u64Rip;
    rFrame.SegCs  = rRegs.u16Cs;
    rFrame.EFlags = static_cast<u32>(rRegs.u64Rflags);
    rFrame.Rsp    = rRegs.u64Rsp;
    rFrame.SegSs  = rRegs.u16Ss;
}

// IOCTL struct for retrieving a trap frame for a specific VCPU.
// The IOCTL code itself (ANIMUS_IOCTL_GET_TRAP_FRAME = ANIMUS_IOCTL(0x850))
// belongs in src/driver/ioctl.hpp alongside the other IOCTL definitions.
struct AnimusTrapFrameIn {
    u32 u32VcpuIndex;
    u32 _pad;
};

} // namespace animus::debug
