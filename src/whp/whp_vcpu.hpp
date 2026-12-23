// SPDX-License-Identifier: MIT
//
// The user-mode vCPU for the WHP backend.
//
// Unlike the kernel Vcpu (core/vcpu.hpp), which owns a VMCS/VMCB, this is a plain
// register cache the run loop fills from WHP after each exit and writes back
// before re-entry. gpr[] is indexed architecturally (rax=0, rcx=1, rdx=2,
// rbx=3, rsp=4, rbp=5, rsi=6, rdi=7, r8=8 .. r15=15). Guest physical memory is
// the host buffer mapped with Whp_Map, so a GPA read is a bounds-checked memcpy
// and a linear translation is a page walk over that buffer.
#pragma once

#include "../shared/types.hpp"
#include "syscall_emulator.hpp"

namespace animus::whp {

// Architectural GPR indices, matching the WHP register order we read back.
enum Gpr : u32 {
    GPR_RAX = 0, GPR_RCX, GPR_RDX, GPR_RBX,
    GPR_RSP,     GPR_RBP, GPR_RSI, GPR_RDI,
    GPR_R8,      GPR_R9,  GPR_R10, GPR_R11,
    GPR_R12,     GPR_R13, GPR_R14, GPR_R15,
    GPR_COUNT,
};

// Segment indices for aSegBase[].
enum Seg : u32 {
    SEG_ES = 0, SEG_CS, SEG_SS, SEG_DS,
    SEG_FS,     SEG_GS, SEG_LDTR, SEG_TR,
    SEG_COUNT,
};

constexpr u64 INVALID_PHYS_ADDR = ~0ull;

struct WhpVcpu {
    u32 u32Cpu = 0;

    u64 au64Gpr[GPR_COUNT] = {};
    u64 u64Rip = 0;
    u64 u64Rflags = 0;
    u64 u64Efer = 0;
    u64 u64Cr3 = 0;
    u64 u64Lstar = 0;   // IA32_LSTAR, read back from WHP each exit
    u64 u64Star = 0;    // IA32_STAR
    u64 au64SegBase[SEG_COUNT] = {};

    // Guest physical memory window (host backing for the WHP GPA mapping).
    u8* pGuestBase = nullptr;
    u64 u64GuestSize = 0;

    SyscallState oSyscall;

    // Read len bytes of guest *physical* memory into dst. Bounds-checked
    // against the mapped window.
    bool Guest_Read(u64 u64Gpa, void* pDst, u64 u64Len) const;

    // Translate a guest *linear* address to a guest physical one by walking the
    // guest's 4-level page tables out of CR3. Returns INVALID_PHYS_ADDR if any
    // level is not present. Handles 1 GiB and 2 MiB large pages.
    u64 Translate(u64 u64Linear) const;
};

} // namespace animus::whp
