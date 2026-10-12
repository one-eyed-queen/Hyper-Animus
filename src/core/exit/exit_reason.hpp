// SPDX-License-Identifier: MIT
//
// vendor-neutral VM-exit reasons. Each backend maps its raw VMX exit
// reason / SVM exit code to one of these so core stays vendor-agnostic.
#pragma once

#include "../../shared/types.hpp"

namespace animus {

enum class ExitReason {
    UNKNOWN,
    CPUID,
    RDMSR,
    WRMSR,
    CR_ACCESS,
    DR_ACCESS,
    IO_INSTRUCTION,
    EXCEPTION,
    EXTERNAL_INTERRUPT,
    NMI,
    HLT,
    VMCALL,
    EPT_NPT_FAULT,
    TRIPLE_FAULT,
    INVALID_GUEST_STATE,
    RDTSC,
    RDTSCP,
    INVD,
    INVLPG,
    XSETBV,
    RDPMC,
    PAUSE,
    WBINVD,
    INVPCID,
    VMFUNC,
    PREEMPT_TIMER,
    XSAVES,
    MTF,
    MONITOR,
    MWAIT,
    DESCRIPTOR_TABLE,

    EXIT_REASON_COUNT
};

const char* ExitReason_Name(ExitReason eReason);

// Per-VCPU exit statistics. All counters are 64-bit to avoid overflow
// on long-running guests. Access is single-threaded (per-LP) so no atomics.
struct ExitStats {
    u64 au64Counts[static_cast<int>(ExitReason::EXIT_REASON_COUNT)] = {};
    u64 u64Total = 0;

    void Record(ExitReason eReason) {
        const auto i = static_cast<int>(eReason);
        if (i < static_cast<int>(ExitReason::EXIT_REASON_COUNT))
            ++au64Counts[i];
        ++u64Total;
    }
};

} // namespace animus
