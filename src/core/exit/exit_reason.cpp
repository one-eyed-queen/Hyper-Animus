// SPDX-License-Identifier: MIT
#include "exit_reason.hpp"

namespace animus {

const char* ExitReason_Name(ExitReason eReason) {
    switch (eReason) {
    case ExitReason::CPUID:               return "CPUID";
    case ExitReason::RDMSR:               return "RDMSR";
    case ExitReason::WRMSR:               return "WRMSR";
    case ExitReason::CR_ACCESS:           return "CR_ACCESS";
    case ExitReason::DR_ACCESS:           return "DR_ACCESS";
    case ExitReason::IO_INSTRUCTION:      return "IO_INSTRUCTION";
    case ExitReason::EXCEPTION:           return "EXCEPTION";
    case ExitReason::EXTERNAL_INTERRUPT:  return "EXTERNAL_INTERRUPT";
    case ExitReason::NMI:                 return "NMI";
    case ExitReason::HLT:                 return "HLT";
    case ExitReason::VMCALL:              return "VMCALL";
    case ExitReason::EPT_NPT_FAULT:       return "EPT_NPT_FAULT";
    case ExitReason::TRIPLE_FAULT:        return "TRIPLE_FAULT";
    case ExitReason::INVALID_GUEST_STATE: return "INVALID_GUEST_STATE";
    case ExitReason::RDTSC:              return "RDTSC";
    case ExitReason::RDTSCP:             return "RDTSCP";
    case ExitReason::INVD:               return "INVD";
    case ExitReason::INVLPG:             return "INVLPG";
    case ExitReason::XSETBV:             return "XSETBV";
    case ExitReason::RDPMC:              return "RDPMC";
    case ExitReason::PAUSE:              return "PAUSE";
    case ExitReason::WBINVD:             return "WBINVD";
    case ExitReason::INVPCID:            return "INVPCID";
    case ExitReason::VMFUNC:             return "VMFUNC";
    case ExitReason::PREEMPT_TIMER:      return "PREEMPT_TIMER";
    case ExitReason::XSAVES:             return "XSAVES";
    case ExitReason::MTF:                return "MTF";
    case ExitReason::MONITOR:            return "MONITOR";
    case ExitReason::MWAIT:              return "MWAIT";
    case ExitReason::DESCRIPTOR_TABLE:   return "DESCRIPTOR_TABLE";
    default:                              return "UNKNOWN";
    }
}

} // namespace animus
