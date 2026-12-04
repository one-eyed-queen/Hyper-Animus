// SPDX-License-Identifier: MIT
//
// AMD-V (SVM) architectural constants.
// Source: AMD APM Vol 2, Chapter 15 (Secure Virtual Machine).
#pragma once

#include "../../../shared/types.hpp"
#include "../../../shared/bits.hpp"

namespace animus::amd {

// CPUID.8000_000Ah:EBX - number of address space identifiers (ASIDs).
// A non-zero count means the processor supports nested paging.
constexpr unsigned CPUID_SVM_NP_BIT = 0;   // EDX[0] = NPT supported

// EFER bits relevant to SVM.
constexpr u64 EFER_LME  = Bit(8);          // long-mode enable
constexpr u64 EFER_LMA  = Bit(10);         // long-mode active
constexpr u64 EFER_SCE  = Bit(0);          // syscall enable
constexpr u64 EFER_SVME = Bit(12);         // SVM enable (must be set before VMRUN)

// MSR_VM_CR (0xC001_0114) bits.
constexpr u64 VM_CR_DPD    = Bit(0);       // debug port disable
constexpr u64 VM_CR_R_INIT = Bit(1);       // intercept INIT in guest
constexpr u64 VM_CR_DIS_A20 = Bit(2);      // disable A20 masking
constexpr u64 VM_CR_LOCK    = Bit(3);      // lock bit (write-once)
constexpr u64 VM_CR_SVMDIS  = Bit(4);      // SVM disabled (firmware lock)

// SVM exit codes stored in VMCB.control.exitcode (partial list).
// AMD APM Vol 2 Appendix C.
constexpr u64 VMEXIT_CR0_READ     = 0x000;
constexpr u64 VMEXIT_CR0_WRITE    = 0x010;
constexpr u64 VMEXIT_DR0_READ     = 0x020;
constexpr u64 VMEXIT_DR0_WRITE    = 0x030;
constexpr u64 VMEXIT_EXCP_BASE    = 0x040; // +N for exception #N
constexpr u64 VMEXIT_INTR         = 0x060;
constexpr u64 VMEXIT_NMI          = 0x061;
constexpr u64 VMEXIT_SMI          = 0x062;
constexpr u64 VMEXIT_INIT         = 0x063;
constexpr u64 VMEXIT_VINTR        = 0x064;
constexpr u64 VMEXIT_CR0_SEL_WRITE= 0x065;
constexpr u64 VMEXIT_IDTR_READ    = 0x066;
constexpr u64 VMEXIT_GDTR_READ    = 0x067;
constexpr u64 VMEXIT_LDTR_READ    = 0x068;
constexpr u64 VMEXIT_TR_READ      = 0x069;
constexpr u64 VMEXIT_IDTR_WRITE   = 0x06A;
constexpr u64 VMEXIT_GDTR_WRITE   = 0x06B;
constexpr u64 VMEXIT_LDTR_WRITE   = 0x06C;
constexpr u64 VMEXIT_TR_WRITE     = 0x06D;
constexpr u64 VMEXIT_RDTSC        = 0x06E;
constexpr u64 VMEXIT_RDPMC        = 0x06F;
constexpr u64 VMEXIT_PUSHF        = 0x070;
constexpr u64 VMEXIT_POPF         = 0x071;
constexpr u64 VMEXIT_CPUID        = 0x072;
constexpr u64 VMEXIT_RSM          = 0x073;
constexpr u64 VMEXIT_IRET         = 0x074;
constexpr u64 VMEXIT_SWINT        = 0x075;
constexpr u64 VMEXIT_INVD         = 0x076;
constexpr u64 VMEXIT_PAUSE        = 0x077;
constexpr u64 VMEXIT_HLT          = 0x078;
constexpr u64 VMEXIT_INVLPG       = 0x079;
constexpr u64 VMEXIT_INVLPGA      = 0x07A;
constexpr u64 VMEXIT_IOIO         = 0x07B;
constexpr u64 VMEXIT_MSR          = 0x07C;
constexpr u64 VMEXIT_TASK_SWITCH  = 0x07D;
constexpr u64 VMEXIT_FERR_FREEZE  = 0x07E;
constexpr u64 VMEXIT_SHUTDOWN     = 0x07F;  // triple fault
constexpr u64 VMEXIT_VMRUN        = 0x080;
constexpr u64 VMEXIT_VMMCALL      = 0x081;
constexpr u64 VMEXIT_VMLOAD       = 0x082;
constexpr u64 VMEXIT_VMSAVE       = 0x083;
constexpr u64 VMEXIT_STGI         = 0x084;
constexpr u64 VMEXIT_CLGI         = 0x085;
constexpr u64 VMEXIT_SKINIT       = 0x086;
constexpr u64 VMEXIT_RDTSCP       = 0x087;
constexpr u64 VMEXIT_ICEBP        = 0x088;
constexpr u64 VMEXIT_WBINVD       = 0x089;
constexpr u64 VMEXIT_MONITOR      = 0x08A;
constexpr u64 VMEXIT_MWAIT        = 0x08B;
constexpr u64 VMEXIT_MWAIT_COND   = 0x08C;
constexpr u64 VMEXIT_XSETBV       = 0x08D;
constexpr u64 VMEXIT_NPF          = 0x400; // nested page fault
constexpr u64 VMEXIT_AVIC_INC_PPR = 0x401;
constexpr u64 VMEXIT_INVALID      = -1ull; // -1: VMRUN failed (invalid vmcb)

} // namespace animus::amd
