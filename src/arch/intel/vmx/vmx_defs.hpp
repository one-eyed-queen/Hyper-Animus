// SPDX-License-Identifier: MIT
//
// Intel VMX architectural constants.
// Source: Intel SDM Vol 3C, Chapter 23-33.
#pragma once

#include "../../../shared/types.hpp"
#include "../../../shared/bits.hpp"

namespace animus::intel {

// CR4 bit that must be set before VMXON (and cleared after VMXOFF).
constexpr u64 CR4_VMXE = Bit(13);

// CR0 bits required/forbidden by IA32_VMX_CR0_FIXED0/1 MSRs.
// We read those at runtime; these are the mandatory-always-1 bits (PE + NE + PG).
constexpr u64 CR0_PE   = Bit(0);
constexpr u64 CR0_NE   = Bit(5);
constexpr u64 CR0_PG   = Bit(31);

// IA32_VMX_BASIC layout (MSR 0x480).
constexpr u64 VMX_BASIC_REVISION_MASK    = 0x7FFF'FFFFull;   // [30:0] VMCS rev id
constexpr u64 VMX_BASIC_VMCS_SIZE_MASK   = 0x1FFFull << 32;  // [44:32] VMCS/VMXON size
constexpr u64 VMX_BASIC_PHYSWIDTH_BIT    = Bit(48);           // 1 = 32-bit phys limit
constexpr u64 VMX_BASIC_DUAL_MONITOR_BIT = Bit(49);
constexpr u64 VMX_BASIC_MEM_TYPE_MASK    = 0xFull << 50;      // [53:50] memory type
constexpr u64 VMX_BASIC_INS_OUTS_BIT     = Bit(54);           // VMX_INSTRUCTION_INFO on I/O
constexpr u64 VMX_BASIC_TRUE_CTL_BIT     = Bit(55);           // true pin/proc/exit/entry ctls

// MSR indices for VMX pin/proc/exit/entry controls and their TRUE variants.
constexpr u32 IA32_VMX_PINBASED_CTLS      = 0x481;
constexpr u32 IA32_VMX_PROCBASED_CTLS     = 0x482;
constexpr u32 IA32_VMX_EXIT_CTLS          = 0x483;
constexpr u32 IA32_VMX_ENTRY_CTLS         = 0x484;
constexpr u32 IA32_VMX_MISC               = 0x485;
constexpr u32 IA32_VMX_CR0_FIXED0         = 0x486;
constexpr u32 IA32_VMX_CR0_FIXED1         = 0x487;
constexpr u32 IA32_VMX_CR4_FIXED0         = 0x488;
constexpr u32 IA32_VMX_CR4_FIXED1         = 0x489;
constexpr u32 IA32_VMX_PROCBASED_CTLS2    = 0x48B;
constexpr u32 IA32_VMX_TRUE_PINBASED_CTLS = 0x48D;
constexpr u32 IA32_VMX_TRUE_PROCBASED_CTLS= 0x48E;
constexpr u32 IA32_VMX_TRUE_EXIT_CTLS     = 0x48F;
constexpr u32 IA32_VMX_TRUE_ENTRY_CTLS    = 0x490;

// VMX basic exit reasons (Intel SDM Table C-1, partial list).
// Each raw u32 exit-reason field in the VMCS has this format:
//   [15:0] basic reason, [27] entry failure, [31] VM-entry during event
constexpr u32 VMX_EXIT_REASON_MASK        = 0x0000'FFFFu;
constexpr u32 VMX_REASON_EXCEPTION_NMI    = 0;
constexpr u32 VMX_REASON_EXTERNAL_INT     = 1;
constexpr u32 VMX_REASON_TRIPLE_FAULT     = 2;
constexpr u32 VMX_REASON_INIT             = 3;
constexpr u32 VMX_REASON_SIPI             = 4;
constexpr u32 VMX_REASON_IO_SMI           = 5;
constexpr u32 VMX_REASON_SMI              = 6;
constexpr u32 VMX_REASON_INT_WINDOW       = 7;
constexpr u32 VMX_REASON_NMI_WINDOW       = 8;
constexpr u32 VMX_REASON_CPUID            = 10;
constexpr u32 VMX_REASON_GETSEC           = 11;
constexpr u32 VMX_REASON_HLT             = 12;
constexpr u32 VMX_REASON_VMCALL          = 18;
constexpr u32 VMX_REASON_VMCLEAR         = 19;
constexpr u32 VMX_REASON_VMLAUNCH        = 20;
constexpr u32 VMX_REASON_VMPTRLD         = 21;
constexpr u32 VMX_REASON_VMPTRST         = 22;
constexpr u32 VMX_REASON_VMREAD          = 23;
constexpr u32 VMX_REASON_VMRESUME        = 24;
constexpr u32 VMX_REASON_VMWRITE         = 25;
constexpr u32 VMX_REASON_VMXOFF          = 26;
constexpr u32 VMX_REASON_VMXON           = 27;
constexpr u32 VMX_REASON_CR_ACCESS        = 28;
constexpr u32 VMX_REASON_DR_ACCESS        = 29;
constexpr u32 VMX_REASON_IO_INSTRUCTION   = 30;
constexpr u32 VMX_REASON_RDMSR           = 31;
constexpr u32 VMX_REASON_WRMSR           = 32;
constexpr u32 VMX_REASON_INVALID_STATE    = 33;
constexpr u32 VMX_REASON_INVD             = 13;
constexpr u32 VMX_REASON_INVLPG           = 14;
constexpr u32 VMX_REASON_RDPMC            = 15;
constexpr u32 VMX_REASON_RDTSC            = 16;
constexpr u32 VMX_REASON_MWAIT            = 36;
constexpr u32 VMX_REASON_MTF              = 37;
constexpr u32 VMX_REASON_MONITOR          = 39;
constexpr u32 VMX_REASON_PAUSE            = 40;
constexpr u32 VMX_REASON_GDTR_IDTR_ACCESS = 46;
constexpr u32 VMX_REASON_LDTR_TR_ACCESS   = 47;
constexpr u32 VMX_REASON_EPT_VIOLATION    = 48;
constexpr u32 VMX_REASON_EPT_MISCONFIG    = 49;
constexpr u32 VMX_REASON_INVEPT           = 50;
constexpr u32 VMX_REASON_RDTSCP           = 51;
constexpr u32 VMX_REASON_INVVPID          = 53;
constexpr u32 VMX_REASON_WBINVD           = 54;
constexpr u32 VMX_REASON_XSETBV           = 55;
constexpr u32 VMX_REASON_INVPCID          = 58;
constexpr u32 VMX_REASON_VMFUNC          = 59;
constexpr u32 VMX_REASON_PREEMPT_TIMER    = 52;
constexpr u32 VMX_REASON_PML_FULL         = 62;
constexpr u32 VMX_REASON_XSAVES          = 63;
constexpr u32 VMX_REASON_XRSTORS         = 64;

} // namespace animus::intel
