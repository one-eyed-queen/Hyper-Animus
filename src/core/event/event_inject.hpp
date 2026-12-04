// SPDX-License-Identifier: MIT
//
// event injection helpers for SVM and VMX.
//
// SVM: writes u64EventInject in the VMCB control area. On next VMRUN the
//      processor delivers the injected event before executing guest code.
//
// VMX: writes VMCS_CTRL_VMENTRY_INTR_INFO (+ error code field when needed).
//      On next VM entry the processor delivers the event.
//
// Both encodings share the same bit layout:
//   [7:0]   vector
//   [10:8]  type (0=ext-int, 2=NMI, 3=hw-exception, 4=sw-int, 6=sw-exception)
//   [11]    deliver error code
//   [31]    valid
//   [63:32] error code (SVM only; VMX uses a separate VMCS field)
#pragma once

#include "../../shared/types.hpp"

namespace animus::amd { struct VmcbControlArea; }

namespace animus::event {

// Exception types shared by both SVM and VMX event-injection encodings.
enum EventType : u32 {
    EVENT_EXT_INT       = 0,
    EVENT_NMI           = 2,
    EVENT_HW_EXCEPTION  = 3,
    EVENT_SW_INT        = 4,
    EVENT_SW_EXCEPTION  = 6,
};

constexpr u64 EVENT_VALID     = 1ull << 31;
constexpr u64 EVENT_ERR_VALID = 1ull << 11;

// x86 exception vectors.
constexpr u8 VECTOR_DE  = 0;
constexpr u8 VECTOR_DB  = 1;
constexpr u8 VECTOR_NMI = 2;
constexpr u8 VECTOR_BP  = 3;
constexpr u8 VECTOR_OF  = 4;
constexpr u8 VECTOR_UD  = 6;
constexpr u8 VECTOR_DF  = 8;
constexpr u8 VECTOR_TS  = 10;
constexpr u8 VECTOR_NP  = 11;
constexpr u8 VECTOR_SS  = 12;
constexpr u8 VECTOR_GP  = 13;
constexpr u8 VECTOR_PF  = 14;
constexpr u8 VECTOR_AC  = 17;

// Exceptions that carry an error code (DF, TS, NP, SS, GP, PF, AC).
inline constexpr bool Has_Error_Code(u8 u8Vector) {
    return u8Vector == VECTOR_DF || u8Vector == VECTOR_TS ||
           u8Vector == VECTOR_NP || u8Vector == VECTOR_SS ||
           u8Vector == VECTOR_GP || u8Vector == VECTOR_PF ||
           u8Vector == VECTOR_AC;
}

// Build the raw injection word (works for both SVM u64EventInject and
// VMX VMENTRY_INTR_INFO - the caller splits the error-code field for VMX).
inline u64 Build_Event(u8 u8Vector, EventType eType, u32 u32ErrCode = 0) {
    u64 u64Val = EVENT_VALID |
                 (static_cast<u64>(eType) << 8) |
                 u8Vector;
    if (Has_Error_Code(u8Vector)) {
        u64Val |= EVENT_ERR_VALID;
        u64Val |= static_cast<u64>(u32ErrCode) << 32;
    }
    return u64Val;
}

// ----- SVM helpers -----

inline void Svm_Inject(amd::VmcbControlArea& rCtl, u8 u8Vector,
                        EventType eType, u32 u32ErrCode = 0) {
    rCtl.u64EventInject = Build_Event(u8Vector, eType, u32ErrCode);
}

inline void Svm_Inject_Gp(amd::VmcbControlArea& rCtl, u32 u32ErrCode = 0) {
    Svm_Inject(rCtl, VECTOR_GP, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Svm_Inject_Ud(amd::VmcbControlArea& rCtl) {
    Svm_Inject(rCtl, VECTOR_UD, EVENT_HW_EXCEPTION);
}

inline void Svm_Inject_Db(amd::VmcbControlArea& rCtl) {
    Svm_Inject(rCtl, VECTOR_DB, EVENT_HW_EXCEPTION);
}

inline void Svm_Inject_Pf(amd::VmcbControlArea& rCtl, u32 u32ErrCode = 0) {
    Svm_Inject(rCtl, VECTOR_PF, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Svm_Inject_Pf_With_Cr2(amd::VmcbControlArea& rCtl, u64 u64Addr, u32 u32ErrCode = 0) {
    __writecr2(u64Addr);
    Svm_Inject(rCtl, VECTOR_PF, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Svm_Inject_Ac(amd::VmcbControlArea& rCtl, u32 u32ErrCode = 0) {
    Svm_Inject(rCtl, VECTOR_AC, EVENT_HW_EXCEPTION, u32ErrCode);
}

// ----- VMX helpers -----
// VMX uses two separate VMCS fields: VMENTRY_INTR_INFO for the event word
// (low 32 bits only) and VMENTRY_EXCEPTION_ERRCODE for the error code.
// The caller passes __vmx_vmwrite; these are header-only so they inline.

inline void Vmx_Inject(u8 u8Vector, EventType eType, u32 u32ErrCode = 0) {
    u64 u64Info = EVENT_VALID |
                  (static_cast<u64>(eType) << 8) |
                  u8Vector;
    if (Has_Error_Code(u8Vector)) {
        u64Info |= EVENT_ERR_VALID;
        __vmx_vmwrite(0x4018, static_cast<u64>(u32ErrCode));
    }
    __vmx_vmwrite(0x4016, u64Info);
}

inline void Vmx_Inject_Gp(u32 u32ErrCode = 0) {
    Vmx_Inject(VECTOR_GP, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Vmx_Inject_Ud() {
    Vmx_Inject(VECTOR_UD, EVENT_HW_EXCEPTION);
}

inline void Vmx_Inject_Db() {
    Vmx_Inject(VECTOR_DB, EVENT_HW_EXCEPTION);
}

inline void Vmx_Inject_Pf(u32 u32ErrCode = 0) {
    Vmx_Inject(VECTOR_PF, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Vmx_Inject_Pf_With_Cr2(u64 u64Addr, u32 u32ErrCode = 0) {
    __writecr2(u64Addr);
    Vmx_Inject(VECTOR_PF, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Vmx_Inject_Ac(u32 u32ErrCode = 0) {
    Vmx_Inject(VECTOR_AC, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Vmx_Inject_Ss(u32 u32ErrCode = 0) {
    Vmx_Inject(VECTOR_SS, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Vmx_Inject_Nmi() {
    u64 u64Info = EVENT_VALID | (static_cast<u64>(EVENT_NMI) << 8) | VECTOR_NMI;
    __vmx_vmwrite(0x4016, u64Info);
}

// ----- SVM additional helpers -----

inline void Svm_Inject_Ss(amd::VmcbControlArea& rCtl, u32 u32ErrCode = 0) {
    Svm_Inject(rCtl, VECTOR_SS, EVENT_HW_EXCEPTION, u32ErrCode);
}

inline void Svm_Inject_Nmi(amd::VmcbControlArea& rCtl) {
    Svm_Inject(rCtl, VECTOR_NMI, EVENT_NMI);
}

inline void Svm_Inject_De(amd::VmcbControlArea& rCtl) {
    Svm_Inject(rCtl, VECTOR_DE, EVENT_HW_EXCEPTION);
}

} // namespace animus::event
