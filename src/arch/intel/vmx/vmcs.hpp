// SPDX-License-Identifier: MIT
//
// VMCS region layout and VMCS-field encoding constants.
//
// A VMCS region is a CPU-managed 4 KiB page. Its first four bytes hold the
// VMCS revision identifier (from IA32_VMX_BASIC[30:0]); the rest is opaque
// to software - all access is through VMREAD / VMWRITE instructions.
//
// This header defines:
//   VmcsRegion  - the 4 KiB struct we allocate (only first field writable by SW)
//   VMCS_F_*    - VMCS-field encoding constants for VMREAD/VMWRITE
//
// Source: Intel SDM Vol 3C Appendix B.
#pragma once

#include "../../../shared/types.hpp"

namespace animus::intel {

// A VMCS region is exactly 4 KiB, naturally aligned.
// Software sets u32RevisionId before VMCLEAR; the remaining bytes are
// entirely owned by the processor.
struct VmcsRegion {
    u32 u32RevisionId;  // must match IA32_VMX_BASIC[30:0] before VMCLEAR/VMPTRLD
    u32 u32AbortCode;   // written by processor on VM-abort; SW reads for diagnostics
    u8  aOpaque[4088];  // CPU-managed; do NOT access directly
};
static_assert(sizeof(VmcsRegion) == 4096, "VmcsRegion must be 4 KiB");

// VMCS field encoding layout (Intel SDM Vol 3C Appendix B).
// Bits [14:13] = width: 0=16-bit, 1=64-bit, 2=32-bit, 3=natural-width
// Bit [10] = access type: 0=full, 1=high (64-bit fields only)
// Bits [9:1] = index
// Bits [12:11] = type: 0=control, 1=VM-exit info, 2=guest state, 3=host state

// --- Guest-state fields (type=2) ---
constexpr u32 VMCS_GUEST_ES_SELECTOR          = 0x0800;
constexpr u32 VMCS_GUEST_CS_SELECTOR          = 0x0802;
constexpr u32 VMCS_GUEST_SS_SELECTOR          = 0x0804;
constexpr u32 VMCS_GUEST_DS_SELECTOR          = 0x0806;
constexpr u32 VMCS_GUEST_FS_SELECTOR          = 0x0808;
constexpr u32 VMCS_GUEST_GS_SELECTOR          = 0x080A;
constexpr u32 VMCS_GUEST_LDTR_SELECTOR        = 0x080C;
constexpr u32 VMCS_GUEST_TR_SELECTOR          = 0x080E;
constexpr u32 VMCS_GUEST_CR0                  = 0x6800;
constexpr u32 VMCS_GUEST_CR3                  = 0x6802;
constexpr u32 VMCS_GUEST_CR4                  = 0x6804;
constexpr u32 VMCS_GUEST_DR7                  = 0x681A;
constexpr u32 VMCS_GUEST_RSP                  = 0x681C;
constexpr u32 VMCS_GUEST_RIP                  = 0x681E;
constexpr u32 VMCS_GUEST_RFLAGS               = 0x6820;
constexpr u32 VMCS_GUEST_CS_BASE              = 0x6808;
constexpr u32 VMCS_GUEST_DS_BASE              = 0x680C;
constexpr u32 VMCS_GUEST_ES_BASE              = 0x6806;
constexpr u32 VMCS_GUEST_FS_BASE              = 0x680E;
constexpr u32 VMCS_GUEST_GS_BASE              = 0x6810;
constexpr u32 VMCS_GUEST_SS_BASE              = 0x680A;
constexpr u32 VMCS_GUEST_LDTR_BASE            = 0x6812;
constexpr u32 VMCS_GUEST_TR_BASE              = 0x6814;
constexpr u32 VMCS_GUEST_GDTR_BASE            = 0x6816;
constexpr u32 VMCS_GUEST_IDTR_BASE            = 0x6818;
constexpr u32 VMCS_GUEST_CS_LIMIT             = 0x4802;
constexpr u32 VMCS_GUEST_DS_LIMIT             = 0x4806;
constexpr u32 VMCS_GUEST_ES_LIMIT             = 0x4800;
constexpr u32 VMCS_GUEST_FS_LIMIT             = 0x4808;
constexpr u32 VMCS_GUEST_GS_LIMIT             = 0x480A;
constexpr u32 VMCS_GUEST_SS_LIMIT             = 0x4804;
constexpr u32 VMCS_GUEST_LDTR_LIMIT           = 0x480C;
constexpr u32 VMCS_GUEST_TR_LIMIT             = 0x480E;
constexpr u32 VMCS_GUEST_GDTR_LIMIT           = 0x4810;
constexpr u32 VMCS_GUEST_IDTR_LIMIT           = 0x4812;
constexpr u32 VMCS_GUEST_CS_AR               = 0x4816;
constexpr u32 VMCS_GUEST_DS_AR               = 0x481A;
constexpr u32 VMCS_GUEST_ES_AR               = 0x4814;
constexpr u32 VMCS_GUEST_FS_AR               = 0x481C;
constexpr u32 VMCS_GUEST_GS_AR               = 0x481E;
constexpr u32 VMCS_GUEST_SS_AR               = 0x4818;
constexpr u32 VMCS_GUEST_LDTR_AR             = 0x4820;
constexpr u32 VMCS_GUEST_TR_AR               = 0x4822;
constexpr u32 VMCS_GUEST_IA32_EFER_FULL      = 0x2806;
constexpr u32 VMCS_GUEST_ACTIVITY_STATE      = 0x4826;
constexpr u32 VMCS_GUEST_INTERRUPTIBILITY    = 0x4824;
constexpr u32 VMCS_GUEST_PENDING_DBG        = 0x6822;
constexpr u32 VMCS_GUEST_LINK_POINTER_FULL  = 0x2800;
constexpr u32 VMCS_GUEST_IA32_DEBUGCTL_FULL = 0x2802;
constexpr u32 VMCS_GUEST_IA32_PAT_FULL      = 0x2804;
constexpr u32 VMCS_GUEST_SYSENTER_CS        = 0x482A;
constexpr u32 VMCS_GUEST_SYSENTER_ESP       = 0x6824;
constexpr u32 VMCS_GUEST_SYSENTER_EIP       = 0x6826;

// --- Host-state fields (type=3) ---
constexpr u32 VMCS_HOST_CS_SELECTOR          = 0x0C02;
constexpr u32 VMCS_HOST_SS_SELECTOR          = 0x0C04;
constexpr u32 VMCS_HOST_DS_SELECTOR          = 0x0C06;
constexpr u32 VMCS_HOST_ES_SELECTOR          = 0x0C00;
constexpr u32 VMCS_HOST_FS_SELECTOR          = 0x0C08;
constexpr u32 VMCS_HOST_GS_SELECTOR          = 0x0C0A;
constexpr u32 VMCS_HOST_TR_SELECTOR          = 0x0C0C;
constexpr u32 VMCS_HOST_CR0                  = 0x6C00;
constexpr u32 VMCS_HOST_CR3                  = 0x6C02;
constexpr u32 VMCS_HOST_CR4                  = 0x6C04;
constexpr u32 VMCS_HOST_RSP                  = 0x6C14;
constexpr u32 VMCS_HOST_RIP                  = 0x6C16;
constexpr u32 VMCS_HOST_FS_BASE              = 0x6C06;
constexpr u32 VMCS_HOST_GS_BASE              = 0x6C08;
constexpr u32 VMCS_HOST_TR_BASE              = 0x6C0A;
constexpr u32 VMCS_HOST_GDTR_BASE            = 0x6C0C;
constexpr u32 VMCS_HOST_IDTR_BASE            = 0x6C0E;
constexpr u32 VMCS_HOST_IA32_EFER_FULL       = 0x2C02;
constexpr u32 VMCS_HOST_IA32_PAT_FULL        = 0x2C00;
constexpr u32 VMCS_HOST_SYSENTER_CS          = 0x4C00;
constexpr u32 VMCS_HOST_SYSENTER_ESP         = 0x6C10;
constexpr u32 VMCS_HOST_SYSENTER_EIP         = 0x6C12;

// --- VM-control fields (type=0) ---
constexpr u32 VMCS_CTRL_PIN_BASED            = 0x4000;
constexpr u32 VMCS_CTRL_CPU_BASED            = 0x4002;
constexpr u32 VMCS_CTRL_CPU_BASED2           = 0x401E;
constexpr u32 VMCS_CTRL_EXCEPTION_BITMAP     = 0x4004;
constexpr u32 VMCS_CTRL_PAGEFAULT_ERRCODE_MASK = 0x4006;
constexpr u32 VMCS_CTRL_PAGEFAULT_ERRCODE_MATCH = 0x4008;
constexpr u32 VMCS_CTRL_CR3_TARGET_COUNT     = 0x400A;
constexpr u32 VMCS_CTRL_VMEXIT_CONTROLS      = 0x400C;
constexpr u32 VMCS_CTRL_VMENTRY_CONTROLS     = 0x4012;
constexpr u32 VMCS_CTRL_VMENTRY_INTR_INFO    = 0x4016;
constexpr u32 VMCS_CTRL_MSR_BITMAP_FULL      = 0x2004;
constexpr u32 VMCS_CTRL_EPT_POINTER_FULL     = 0x201A;
constexpr u32 VMCS_CTRL_VPID                 = 0x0000;
constexpr u32 VMCS_CTRL_VMEXIT_MSR_STORE_COUNT = 0x400E;
constexpr u32 VMCS_CTRL_VMEXIT_MSR_LOAD_COUNT  = 0x4010;
constexpr u32 VMCS_CTRL_VMENTRY_MSR_LOAD_COUNT = 0x4014;
constexpr u32 VMCS_CTRL_VMENTRY_EXCEPTION_ERRCODE = 0x4018;
constexpr u32 VMCS_CTRL_VMENTRY_INSTR_LENGTH = 0x401A;
constexpr u32 VMCS_CTRL_IO_BITMAP_A_FULL     = 0x2000;
constexpr u32 VMCS_CTRL_IO_BITMAP_B_FULL     = 0x2002;
constexpr u32 VMCS_CTRL_TSC_OFFSET_FULL      = 0x2010;
constexpr u32 VMCS_CTRL_CR0_GUEST_HOST_MASK  = 0x6000;
constexpr u32 VMCS_CTRL_CR4_GUEST_HOST_MASK  = 0x6002;
constexpr u32 VMCS_CTRL_CR0_READ_SHADOW      = 0x6004;
constexpr u32 VMCS_CTRL_CR4_READ_SHADOW      = 0x6006;
constexpr u32 VMCS_CTRL_PLE_GAP              = 0x4020;
constexpr u32 VMCS_CTRL_PLE_WINDOW           = 0x4022;
constexpr u32 VMCS_CTRL_PML_ADDRESS_FULL     = 0x200E;
constexpr u32 VMCS_GUEST_PML_INDEX           = 0x0812;
constexpr u32 VMCS_GUEST_PREEMPT_TIMER_VALUE = 0x482E;
constexpr u32 VMCS_CTRL_VMFUNC_CONTROLS_FULL = 0x2018;
constexpr u32 VMCS_CTRL_EPTP_LIST_ADDR_FULL  = 0x2024;
constexpr u32 VMCS_CTRL_TSC_MULTIPLIER_FULL  = 0x2032;

// --- VM-exit information fields (type=1) ---
constexpr u32 VMCS_RO_INSTR_ERROR            = 0x4400;
constexpr u32 VMCS_RO_EXIT_REASON            = 0x4402;
constexpr u32 VMCS_RO_EXIT_INTR_INFO         = 0x4404;
constexpr u32 VMCS_RO_EXIT_INTR_ERRCODE      = 0x4406;
constexpr u32 VMCS_RO_EXIT_QUALIFICATION     = 0x6400;
constexpr u32 VMCS_RO_GUEST_LINEAR_ADDR      = 0x640A;
constexpr u32 VMCS_RO_GUEST_PHYSICAL_ADDR    = 0x2400;
constexpr u32 VMCS_RO_IDT_VECTORING_INFO     = 0x4408;
constexpr u32 VMCS_RO_IDT_VECTORING_ERRCODE  = 0x440A;
constexpr u32 VMCS_RO_INSTR_LENGTH           = 0x440C;
constexpr u32 VMCS_RO_INSTR_INFO             = 0x440E;

} // namespace animus::intel
