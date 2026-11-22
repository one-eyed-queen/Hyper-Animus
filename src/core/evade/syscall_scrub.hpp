// SPDX-License-Identifier: MIT
//
// Per-SystemInformationClass syscall return scrub.
//
// emulate::AfterScrub's Scrub_* handlers all reduce to "zero the output
// buffer's leading 8 bytes" - correct for a scalar NTSTATUS-shaped
// return, too blunt for NtQuerySystemInformation: the output's actual
// shape depends on the SystemInformationClass argument (now carried as
// emulate::AfterScrubPending::u64Arg0 - see after_scrub.hpp), and zeroing
// the front of some of those structures reports the OPPOSITE of what a
// caller trying to hide a debugger/hypervisor wants.
//
// SYSTEM_KERNEL_DEBUGGER_INFORMATION is the clearest example:
// {BOOLEAN KernelDebuggerEnabled; BOOLEAN KernelDebuggerNotPresent;}.
// Zeroing both bytes reports KernelDebuggerNotPresent=FALSE - "a debugger
// IS present" - backwards from the intended effect. This module adds the
// one level of real per-class dispatch AfterScrub was missing, for the
// handful of classes where the generic zero-fill is actually wrong
// rather than merely imprecise.
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../emulate/after_scrub.hpp"

namespace animus::evade {

// SYSTEM_INFORMATION_CLASS values this module has a dedicated handler
// for. Not WDK-defined constants - this environment has no WDK, and
// Microsoft does not document the full enum - these are the values
// commonly cited across NT-internals references and existing kernel
// driver/anti-detect source for the two classes handled here.
constexpr u64 SYSTEM_INFO_CLASS_KERNEL_DEBUGGER = 35;   // SystemKernelDebuggerInformation
constexpr u64 SYSTEM_INFO_CLASS_CODE_INTEGRITY  = 103;  // SystemCodeIntegrityInformation (matches
                                                         // tui/tui_startup.cpp's own probe side)

// SYSTEM_CODEINTEGRITY_INFORMATION's two caller-visible bits this scrub
// clears - same constants tui/tui_startup.cpp's probe side already uses,
// kept in lockstep deliberately (one hides what the other side reports).
constexpr u32 CODEINTEGRITY_OPTION_TESTSIGN          = 0x02;
constexpr u32 CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED = 0x400;

class SyscallScrub {
public:
    // True when u64Arg0 (the SystemInformationClass) is one this module
    // has a dedicated handler for. emulate::AfterScrub::Scrub falls back
    // to its own generic scrub when this returns false - every other
    // SystemInformationClass, and every non-NtQuerySystemInformation
    // syscall, is unaffected by this module.
    static bool Has_Class_Scrub(u64 u64Arg0);

    // Apply the class-specific scrub. rPending's u64Arg0 selects the
    // handler; u64OutPtr/u64OutLen/u64Cr3 are the same guest output
    // buffer AfterScrub::Scrub already resolved before calling in here.
    // Status::FAILED (never corrupts anything, never partially writes) if
    // the buffer is too short for the handler's structure, or the guest
    // read/write itself fails - AfterScrub counts that as a dropped scrub,
    // same as every other failure path it already has.
    static Status Scrub(const emulate::AfterScrubPending& rPending);

private:
    static Status Scrub_Kernel_Debugger(const emulate::AfterScrubPending& rPending);
    static Status Scrub_Code_Integrity(const emulate::AfterScrubPending& rPending);
};

} // namespace animus::evade
