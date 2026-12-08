// SPDX-License-Identifier: MIT
//
// syscall-after-scrub: return-path output scrubbing behind
// the EFER.SCE syscall hook.
//
// why this exists: the EFER.SCE hook clears SCE so every guest SYSCALL
// #UDs; we emulate it and resume. the kernel service then runs to the end
// and writes its output into the caller's user buffer (RDX) before SYSRET.
// we never see that return, so scrubbing the syscall output - the one
// thing the old SyscallFootprints did - has to happen on the return path.
//
// Design:
//   user  SYSCALL#UD -> Emulate_Syscall -> resume
//   guest kernel service writes output to user buffer
//   kernel SYSRET -> #UD (SCE forced off) -> Emulate_Sysret(bForceTf=1)
//                                              -> resume with RFLAGS.TF=1
//   first user instruction -> #DB -> AfterScrub::Scrub() -> disarm/clear TF
//
// everything is caller-set: enabled flag, PID scope (0=all, ~0=registry
// set, else a pid), class mask, and the syscall-number set to scrub. no
// baked-in lists, no fork data - same stance as the other layers.
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../vcpu.hpp"
#include "../../platform/memory/guest_va.hpp"

namespace animus::emulate {

// Upper bound on the caller-supplied scrubbed syscall-number set.
constexpr u32 ANIMUS_AFTER_SCRUB_MAX_SYCALLS = 8;

// Scrub classes selectable through AfterScrubConfig::u32ClassMask.
enum class ScrubClass : u32 {
    NONE                 = 0,
    SYSTEM_MODULE_INFO  = 1,
    KERNEL_DEBUGGER_INFO = 2,
    CODE_INTEGRITY       = 3,
    FILE_ATTRIBUTES     = 4,
    NTSTATUS             = 5,
};

constexpr u32 SCRUB_CLASS_COUNT = static_cast<u32>(ScrubClass::NTSTATUS) + 1u;

// Per-syscall scrub context, held on the owning VCPU while a scrub is owed.
struct AfterScrubPending {
    bool     bArmed     = false;
    u64      u64SyscallNum = 0;
    u64      u64OutPtr  = 0;
    u64      u64OutLen  = 0;
    // The syscall's own first argument (R10 at the `syscall` entry point -
    // ntdll's stub moves RCX there before trapping, since `syscall`
    // clobbers RCX). For NtQuerySystemInformation this is the
    // SystemInformationClass value; core/evade/syscall_scrub.cpp switches
    // on it to pick a scrub narrower than "zero the first 8 bytes".
    // Meaningless for a syscall number syscall_scrub.cpp doesn't
    // recognize - carried anyway so arming never has to guess which
    // syscalls will want it later.
    u64      u64Arg0    = 0;
    u64      u64Cr3     = 0;
    u64      u64Pid     = 0;
    u64      u64Tid     = 0;
    u32      u32CoreId  = 0;
};

struct AfterScrubConfig {
    bool     bEnabled                 = false;
    u32      u32ClassMask            = 0;
    u64      u64TargetPid           = 0;
    u32      u32ScrubbedSyscallCount = 0;
    u32      au32ScrubbedSyscalls[ANIMUS_AFTER_SCRUB_MAX_SYCALLS] = {};
};

class AfterScrub {
public:
    static Status Set_Config(const AfterScrubConfig& rCfg);
    const AfterScrubConfig& Get_Config() const { return m_oConfig; }

    // True when the (syscall, pid, tid) pair falls inside the caller-
    // configured scope. Cheap; called from the #UD arm path.
    bool Should_Arm(u64 u64SyscallNum, u64 u64Pid, u64 u64Tid) const;

    // Record (or clear) the armed pending context on the owning VCPU.
    void   Arm(Vcpu& rVcpu, const AfterScrubPending& rPending);
    void   Disarm(Vcpu& rVcpu);

    // True when this VCPU's armed context is owed a scrub right now (the
    // #DB fired on the first user instruction after a TF-forced SYSRET).
    bool   Should_Scrub(Vcpu& rVcpu, u64 u64Tid) const;

    // Run the scrub for the armed context. Consumes the pending state.
    // Returns Status::OK when nothing was owed or a scrub was applied;
    // Status::FAILED when the scrub could not be carried out (passthrough -
    // never corrupt the caller's memory).
    Status Scrub(Vcpu& rVcpu);

    // Scrub counters (IOCTL reads; updated under the module lock).
    u64 Scrub_Arms() const;
    u64 Scrub_Applied() const;
    u64 Scrub_Dropped() const;
    u64 Scrub_Failures() const;

    // Scrub-class handlers. Each rewrites the caller-visible output field
    // at the armed context's output pointer back to a clean value.
    Status Scrub_Kernel_Debugger_Info(const AfterScrubPending& rPending);
    Status Scrub_File_Attributes(const AfterScrubPending& rPending);
    Status Scrub_NTSTATUS(const AfterScrubPending& rPending);
    Status Scrub_System_Module_Info(const AfterScrubPending& rPending);

private:
    Status Scrub_Clean_Value(const AfterScrubPending& rPending);

    AfterScrubConfig m_oConfig = {};
    // mutable: Should_Arm and the stats readers are const but still need
    // to take this lock - see Set_Config/Should_Arm in after_scrub.cpp.
    mutable KSPIN_LOCK m_oLock = {};
    u64 m_u64Arms = 0;
    u64 m_u64Applied = 0;
    u64 m_u64Dropped = 0;
    u64 m_u64Failures = 0;
};

AfterScrub& After_Scrub();

// Map a guest syscall number + its own first argument onto a scrub class.
// The argument matters for NtQuerySystemInformation: the syscall number
// alone says nothing about which SystemInformationClass was requested,
// and that class is what actually determines the output's shape.
// Caller-supplied syscall sets drive what gets scrubbed; unrecognized
// (number, arg0) pairs map to ScrubClass::NONE (no scrub) and pass
// through.
ScrubClass Scrub_Class_For_Syscall(u64 u64SyscallNum, u64 u64Arg0);

} // namespace animus::emulate
