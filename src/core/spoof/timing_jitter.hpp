// SPDX-License-Identifier: MIT
//
// Timing jitter: TSC-reading timing normalisation.
//
// hides exit cost (exits, filtered cpuid, emulated MSRs) from a timing
// probe: a guest timing rdtsc deltas across an rdtsc/cpuid/rdtsc sequence
// should see a native-looking distribution, not our exit latency. generic -
// every threshold comes from the caller via IOCTL, nothing baked in.
//
// each rdtsc/rdtscp the guest runs returns a synthetic value. first read
// in a thread seeds off the real TSC, every read after bumps the counter
// by one Irwin-Hall sample centered on the caller's cpuid-cost average (so
// an exit looks about as pricey as a cpuid on bare metal). a cpuid after
// an rdtsc marks the thread as probing and adds one more sample. we don't
// track wall time - only deltas matter here, drift is fine. same shape as
// the HyperDbg hyperevade scaffold this replaces, minus its unfinished bits.
//
// per-VCPU (owning LP, no locks). optional pid scope (0 = all, else that
// pid from PsGetCurrentProcess, same trick the syscall log uses).
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../vcpu.hpp"

namespace animus::spoof {

// Caller-supplied configuration (ANIMUS_IOCTL_TIMING_JITTER, see
// driver/ioctl.hpp). All values are TSC-clock units.
struct TimingJitterConfig {
    u64  u64CpuidAverage          = 0;    // mean TSC cost attributed to a CPUID exit
    u64  u64CpuidStandardDeviation = 0;   // spread of that cost
    // Scope selector: 0 = every process; ~0ull = only the caller-chosen set
    // registered via ANIMUS_IOCTL_PROCESS_TRACK (multi-target);
    // any other value = exactly that PID.
    u64  u64TargetPid             = 0;
    bool bEnabled                 = false;
};

class TimingJitter {
public:
    // Replace the configuration wholesale (IOCTL payload is authoritative).
    // Disabling resets all per-thread state on every VCPU on next exit.
    Status Configure(const TimingJitterConfig& rConfig);

    const TimingJitterConfig& Config() const { return m_oConfig; }

    // Called from the RDTSC/RDTSCP exit handlers, after TSC offsetting
    // (Adjust_Tsc) and before the value is written back to the guest.
    // Rewrites ru64Tsc to the synthetic value when the feature is active
    // for the current process/thread; returns true when it did so.
    bool Handle_Rdtsc(TimingJitterState& rState, u64& ru64Tsc);

    // Called from the CPUID exit handler. Adds one sample to the synthetic
    // clock when an RDTSC has pinned the current thread (so the classic
    // RDTSC->CPUID->RDTSC probe measures a native-looking delta).
    void Handle_Cpuid(TimingJitterState& rState);

    // Cheap gate used by the exit paths.
    bool Is_Active_For_Current_Process() const;

private:
    // One Irwin-Hall (12 uniforms) unit-normal sample, scaled by the
    // configured spread. Integer-only; no kernel FP. n.b.: returns a value
    // in (avg - 6*spread, avg + 6*spread).
    static u64 Sample(u64 u64Average, u64 u64StandardDeviation);

    TimingJitterConfig m_oConfig = {};
};

// Singleton - same idiom as emulate::Syscall_Log().
TimingJitter& Timing_Jitter();

} // namespace animus::spoof
