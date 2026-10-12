// SPDX-License-Identifier: MIT
#include "exit_dispatch.hpp"
#include "../../platform/codex/codex.hpp"

namespace animus {

bool Dispatch_Exit(Vcpu& oVcpu, ExitReason eReason) {
    UNREFERENCED_PARAMETER(oVcpu);

    switch (eReason) {
    case ExitReason::CPUID:
    case ExitReason::RDMSR:
    case ExitReason::WRMSR:
    case ExitReason::VMCALL:
    case ExitReason::EXTERNAL_INTERRUPT:
    case ExitReason::NMI:
        return true;

    case ExitReason::TRIPLE_FAULT:
        ANIMUS_ERR("dispatch: triple fault on LP %u", oVcpu.u32Index);
        return false;

    case ExitReason::INVALID_GUEST_STATE:
        ANIMUS_ERR("dispatch: invalid guest state on LP %u", oVcpu.u32Index);
        return false;

    case ExitReason::CR_ACCESS:
    case ExitReason::DR_ACCESS:
    case ExitReason::IO_INSTRUCTION:
    case ExitReason::EXCEPTION:
    case ExitReason::HLT:
    case ExitReason::EPT_NPT_FAULT:
    case ExitReason::UNKNOWN:
    default:
        ANIMUS_TRACE("vm-exit: %s (%d)", ExitReason_Name(eReason), (int)eReason);
        return true;
    }
}

} // namespace animus
