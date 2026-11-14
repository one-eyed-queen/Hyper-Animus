// SPDX-License-Identifier: MIT
//
// Intrinsics callable from bytecode via CALL_INTRINSIC(index).
// Each pops its own arguments and pushes its result. Runs in VMX-root
// at HIGH_LEVEL — no allocation, no spinlocks, no paged memory.
#include "bytecode.hpp"

#ifdef _KERNEL_MODE
#include <intrin.h>
#endif

namespace animus::script {

// Intrinsic indices — keep in sync with the compiler (src/script/compiler.cpp).
enum Intrinsic : u8 {
    INTRINSIC_CR3       = 0,   // () -> u64
    INTRINSIC_RIP       = 1,   // () -> u64
    INTRINSIC_PID       = 2,   // () -> u64 (exit_reason-side PID, not a syscall arg)
    INTRINSIC_CORE_ID   = 3,   // () -> u64
    INTRINSIC_EXIT_REASON = 4, // () -> u64
    INTRINSIC_QUAL      = 5,   // () -> u64
    INTRINSIC_GPA       = 6,   // () -> u64
    INTRINSIC_RDMSR     = 7,   // (msr_index) -> u64
    INTRINSIC_RDPMC     = 8,   // (pmc_index) -> u64
    INTRINSIC_IO_IN     = 9,   // (port, size) -> u64 (size: 1/2/4)
};

Status Dispatch_Intrinsic(u8 u8Index, VmState& rState) {
    u64 a, b;

    switch (static_cast<Intrinsic>(u8Index)) {
    case INTRINSIC_CR3:
        Vm_Push(rState, rState.pCtx->u64Cr3);
        return Status::OK;

    case INTRINSIC_RIP:
        Vm_Push(rState, rState.pCtx->aRegs[16]);  // rip is index 16
        return Status::OK;

    case INTRINSIC_PID: {
#ifdef _KERNEL_MODE
        const u64 u64Pid = reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess()));
#else
        const u64 u64Pid = 0;
#endif
        Vm_Push(rState, u64Pid);
        return Status::OK;
    }

    case INTRINSIC_CORE_ID:
        Vm_Push(rState, rState.pCtx->u32CoreId);
        return Status::OK;

    case INTRINSIC_EXIT_REASON:
        Vm_Push(rState, rState.pCtx->u64ExitReason);
        return Status::OK;

    case INTRINSIC_QUAL:
        Vm_Push(rState, rState.pCtx->u64Qual);
        return Status::OK;

    case INTRINSIC_GPA:
        Vm_Push(rState, rState.pCtx->u64Gpa);
        return Status::OK;

    case INTRINSIC_RDMSR: {
#ifdef _KERNEL_MODE
        if (!Vm_Pop(rState, a)) return Status::FAILED;
        const u64 v = __readmsr(static_cast<unsigned long>(a));
        Vm_Push(rState, v);
#else
        if (!Vm_Pop(rState, a)) return Status::FAILED;
        Vm_Push(rState, 0);
#endif
        return Status::OK;
    }

    case INTRINSIC_RDPMC: {
#ifdef _KERNEL_MODE
        if (!Vm_Pop(rState, a)) return Status::FAILED;
        const u64 v = __readpmc(static_cast<unsigned long>(a));
        Vm_Push(rState, v);
#else
        if (!Vm_Pop(rState, a)) return Status::FAILED;
        Vm_Push(rState, 0);
#endif
        return Status::OK;
    }

    case INTRINSIC_IO_IN: {
        if (!Vm_Pop(rState, b) || !Vm_Pop(rState, a)) return Status::FAILED;
#ifdef _KERNEL_MODE
        u64 v = 0;
        switch (b) {
        case 1: v = __inbyte(static_cast<unsigned short>(a)); break;
        case 2: v = __inword(static_cast<unsigned short>(a)); break;
        case 4: v = __indword(static_cast<unsigned short>(a)); break;
        default: return Status::FAILED;
        }
        Vm_Push(rState, v);
#else
        Vm_Push(rState, 0);
#endif
        return Status::OK;
    }

    default:
        return Status::FAILED;
    }
}

} // namespace animus::script
