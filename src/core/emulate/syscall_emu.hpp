// SPDX-License-Identifier: MIT
//
// SYSCALL / SYSRET instruction emulation.
//
// Faithfully reproduces the architectural behavior of SYSCALL and SYSRET
// as documented in Intel SDM Vol 2B and AMD APM Vol 3. Used when the guest
// triggers #UD due to EFER.SCE being cleared (the EFER-hook technique) or
// when the hypervisor needs to emulate these instructions for any reason.
//
// The caller is responsible for:
//   1. Reading the guest RIP, RFLAGS, and GPRs before calling.
//   2. Writing back the modified RIP, RFLAGS, CS, and SS to the VMCS/VMCB.
//
// Paraphrased from public Intel/AMD architecture manuals; does not copy any
// GPL source.
#pragma once

#include "../../shared/types.hpp"
#include "../../platform/cpu/msr.hpp"

namespace animus::emulate {

struct SegDesc {
    u16 u16Sel;
    u64 u64Base;
    u32 u32Limit;
    u16 u16Attr;
};

struct SyscallResult {
    u64     u64Rip;
    u64     u64Rflags;
    u64     u64Rcx;
    u64     u64R11;
    SegDesc oCs;
    SegDesc oSs;
};

struct SysretResult {
    u64     u64Rip;
    u64     u64Rflags;
    SegDesc oCs;
    SegDesc oSs;
};

// SYSCALL emulation (64-bit long mode).
// u64Rip      = guest RIP (points to SYSCALL instruction)
// u32InstrLen = instruction length (from exit qualification)
// u64Rflags   = guest RFLAGS
inline SyscallResult Emulate_Syscall(u64 u64Rip, u32 u32InstrLen, u64 u64Rflags) {
    SyscallResult r{};

    r.u64Rcx = u64Rip + u32InstrLen;
    r.u64Rip = cpu::Read_Msr(0xC0000082);  // IA32_LSTAR

    r.u64R11    = u64Rflags;
    const u64 u64Fmask = cpu::Read_Msr(0xC0000084);  // IA32_FMASK
    r.u64Rflags = u64Rflags & ~(u64Fmask | (1ull << 16));  // clear RF too

    const u64 u64Star = cpu::Read_Msr(0xC0000081);  // IA32_STAR
    const u16 u16KernelCs = static_cast<u16>((u64Star >> 32) & ~3u);

    // CS = STAR[47:32] & ~3, kernel code segment
    r.oCs.u16Sel   = u16KernelCs;
    r.oCs.u64Base  = 0;
    r.oCs.u32Limit = 0xFFFFFFFF;
    r.oCs.u16Attr  = 0xA09B;  // L+P+S+DPL0+Code(E/R)

    // SS = STAR[47:32] + 8
    r.oSs.u16Sel   = u16KernelCs + 8;
    r.oSs.u64Base  = 0;
    r.oSs.u32Limit = 0xFFFFFFFF;
    r.oSs.u16Attr  = 0xC093;  // G+DB+P+S+DPL0+Data(R/W)

    return r;
}

// SYSRET emulation (64-bit long mode, returning to 64-bit user code).
// u64Rcx = RCX (return RIP), u64R11 = R11 (return RFLAGS)
// bForceTf = when true, force RFLAGS.TF to 1 before resuming - used by the
//           after-scrub return path (see core/emulate/after_scrub.hpp): the
//           scrubbed SYSRET is emulated with the single-step trap armed so the
//           scrub runs on the first user instruction via #DB.
inline SysretResult Emulate_Sysret(u64 u64Rcx, u64 u64R11, bool bForceTf = false) {
    SysretResult r{};

    r.u64Rip = u64Rcx;

    constexpr u64 kRflagsMask = (1ull << 16) | (1ull << 17) | 0x00000002ull;
    r.u64Rflags = (u64R11 & ~kRflagsMask) | 0x00000002ull;  // clear RF+VM, set bit1
    if (bForceTf)
        r.u64Rflags |= (1ull << 8);   // TF = 1 -> #DB before the first user instr

    const u64 u64Star = cpu::Read_Msr(0xC0000081);  // IA32_STAR
    const u16 u16UserBase = static_cast<u16>(u64Star >> 48);

    // CS = (STAR[63:48] + 16) | 3
    r.oCs.u16Sel   = (u16UserBase + 16) | 3;
    r.oCs.u64Base  = 0;
    r.oCs.u32Limit = 0xFFFFFFFF;
    r.oCs.u16Attr  = 0xA0FB;  // L+P+S+DPL3+Code(E/R)

    // SS = (STAR[63:48] + 8) | 3
    r.oSs.u16Sel   = (u16UserBase + 8) | 3;
    r.oSs.u64Base  = 0;
    r.oSs.u32Limit = 0xFFFFFFFF;
    r.oSs.u16Attr  = 0xC0F3;  // G+DB+P+S+DPL3+Data(R/W)

    return r;
}

} // namespace animus::emulate
