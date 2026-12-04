// SPDX-License-Identifier: MIT
#include "timing_jitter.hpp"
#include "../process/process_track.hpp"
#include <ntddk.h>
#include <intrin.h>

namespace animus::spoof {

static TimingJitter g_oJitter;

TimingJitter& Timing_Jitter() { return g_oJitter; }

Status TimingJitter::Configure(const TimingJitterConfig& rConfig) {
    if (rConfig.bEnabled) {
        // A zero spread with a zero average is a degenerate
        // configuration: the guest would see TSC frozen at the seed
        // forever. Reject it instead of silently bricking the guest's
        // time base.
        if (rConfig.u64CpuidAverage == 0 && rConfig.u64CpuidStandardDeviation == 0)
            return Status::FAILED;   // maps to STATUS_INVALID_PARAMETER in device.cpp
    }

    m_oConfig = rConfig;   // plain copy; the exit paths only read it
    return Status::OK;
}

// Scope selectors for u64TargetPid in TimingJitterConfig:
//   0        = every process
//   ~0ull    = only the set registered via ANIMUS_IOCTL_PROCESS_TRACK
//              (a caller-chosen multiple set; see process::Process_Track)
//   anything else = exactly that PID
static constexpr u64 TIMING_TARGET_ALL      = 0ull;
static constexpr u64 TIMING_TARGET_REGISTRY = ~0ull;

bool TimingJitter::Is_Active_For_Current_Process() const {
    if (!m_oConfig.bEnabled)
        return false;

    // Same PsGetCurrentProcess-id idiom the syscall log uses to tag
    // entries - see src/core/emulate/syscall_log.cpp.
    const u64 u64Pid = reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess()));

    if (m_oConfig.u64TargetPid == TIMING_TARGET_ALL)
        return true;
    if (m_oConfig.u64TargetPid == TIMING_TARGET_REGISTRY)
        return animus::process::Process_Track().Is_Tracked_Pid(u64Pid);
    return u64Pid == m_oConfig.u64TargetPid;
}

bool TimingJitter::Handle_Rdtsc(TimingJitterState& rState, u64& ru64Tsc) {
    if (!Is_Active_For_Current_Process())
        return false;

    const u64 u64ThreadId =
        reinterpret_cast<u64>(PsGetCurrentThreadId());

    if (rState.u64ThreadId != u64ThreadId) {
        // New thread bound to this LP: re-seed the synthetic clock.
        rState.u64ThreadId        = u64ThreadId;
        rState.u64RevealedByRdtsc = 0;
        rState.bCpuidAfterRdtsc   = false;
    }

    if (rState.u64RevealedByRdtsc == 0) {
        // First read in this thread - seed from the real TSC. The guest's
        // first sample is real; only subsequent deltas are synthetic.
        rState.u64RevealedByRdtsc = ru64Tsc;
        return true;    // caller returns this value as-is
    }

    if (!rState.bCpuidAfterRdtsc) {
        rState.u64RevealedByRdtsc +=
            Sample(m_oConfig.u64CpuidAverage, m_oConfig.u64CpuidStandardDeviation);
    } else {
        // Mid-probe: the delta the guest computes must be exactly the
        // CPUID-shaped sample from the CPUID handler, not a VM-exit
        // latency. Consume the flag so the *next* RDTSC advances again -
        // the fork never reset it, which froze every later read for the
        // life of the thread.
        rState.bCpuidAfterRdtsc = false;
    }
    ru64Tsc = rState.u64RevealedByRdtsc;
    return true;
}

void TimingJitter::Handle_Cpuid(TimingJitterState& rState) {
    if (!Is_Active_For_Current_Process())
        return;
    if (rState.u64RevealedByRdtsc == 0)
        return;    // no pinned RDTSC in this thread - nothing to blend

    rState.u64RevealedByRdtsc +=
        Sample(m_oConfig.u64CpuidAverage, m_oConfig.u64CpuidStandardDeviation);
    rState.bCpuidAfterRdtsc = true;
}

u64 TimingJitter::Sample(u64 u64Average, u64 u64StandardDeviation) {
    if (u64StandardDeviation == 0)
        return u64Average;    // degenerate: constant step

    // Per-call entropy: TSC-seeded xorshift state. Local (not shared)
    // so concurrent VM-exits on different LPs never interleave it.
    u64 u64Entropy = __rdtsc() | 1ull;

    // Irwin-Hall: sum of 12 uniform draws, mean 393210, stddev ~65536.
    // Subtracting the mean leaves a unit-normal variable scaled by 65536.
    i64 i64Deviation = 0;
    for (u32 i = 0; i < 12; ++i) {
        u64Entropy ^= u64Entropy << 13;
        u64Entropy ^= u64Entropy >> 7;
        u64Entropy ^= u64Entropy << 17;
        i64Deviation += static_cast<i64>(u64Entropy & 0xFFFF);   // [0, 65535]
    }
    i64Deviation -= 393210;   // mean of 12*[0,65535]

    // result = average + stddev * deviation / 65536  (integer math only)
    const i64 i64Step = static_cast<i64>(u64StandardDeviation) * i64Deviation / 65536;
    const i64 i64Result = static_cast<i64>(u64Average) + i64Step;
    return i64Result < 0 ? 0 : static_cast<u64>(i64Result);
}

} // namespace animus::spoof
