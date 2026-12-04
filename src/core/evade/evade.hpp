// SPDX-License-Identifier: MIT
//
// optional evade layer: the caller-configured bypass surface
// recovered from the hv-src fork's hyperevade bypass mechanism (the 0x1337
// activation handshake, the SyscallBypassMagic hijack marker and the fake
// CPU identity) without the hardcoded magic values, baked-in identity lists
// or fork-owned plumbing: the activation leaf, the bypass magic, the PID
// scope and the fake identity values all arrive through the caller (IOCTL /
// C API / CLI).
//
// This is the optional counterpart to the debuggee-transparency layer: when
// the caller enables it, guest processes inside the configured scope can be
// driven through a fake machine identity (delivered via the backend CPUID
// override list, PID-scoped by the process finder) and their bypass-style
// syscall traffic can be observed at the syscall hook.

#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../vcpu.hpp"
#include "../process/process_track.hpp"

namespace animus::evade {

// Every field here defaults to an inert zero/sentinel, not a value lifted
// from the hv-src fork this layer's *mechanism* (not its values) was
// recovered from - bEnabled starts false regardless, but a caller that
// enables this and forgets to set, say, u64ActivationLeaf should get an
// obviously-inert 0, never the original fork's 0x1337 handshake leaf or
// its 0x1337133713371337 bypass magic sitting in the shipped binary as a
// default member initializer. See the project's standing instruction: the
// generic activation/hijack mechanism is in scope, specific hardcoded
// fingerprint values from the source fork are not, ever - including as
// defaults nobody explicitly asked for.
struct EvadeConfig {
    bool     bEnabled          = false;
    u64      u64ActivationLeaf = 0;
    u64      u64BypassMagic    = 0;
    u64      u64TargetPid     = 0;  // 0 = all processes; ~0 = registry set; else pid

    // Fake CPUID identity applied to armed bypass targets (via the backend
    // override list, PID-scoped). Mask bit0=EAX, bit1=EBX, bit2=ECX, bit3=EDX.
    u32      u32FakeMask      = 0xFu;
    u32      u32FakeLeaf       = 0;
    u32      u32FakeSubleaf   = 0xFFFFFFFF;  // wildcard, matches CpuidOverride's convention
    u32      u32FakeEax        = 0;
    u32      u32FakeEbx        = 0;
    u32      u32FakeEcx        = 0;
    u32      u32FakeEdx        = 0;
};

class Evade {
public:
    static Status Set_Config(const EvadeConfig& rCfg);
    const EvadeConfig& Get_Config() const { return m_oConfig; }

    // True when the guest CPUID leaf of an in-scope process is the
    // caller-configured activation leaf: the bypass target is armed and its
    // caller-registered fake identity becomes reportable.
    bool Should_Arm(u64 u64Leaf, u64 u64Cr3, u64* pu64Pid = nullptr) const;

    // True when a guest syscall argument of an in-scope process carries the
    // caller-configured bypass magic: the bypass-eligible path was taken.
    bool Should_Hijack(u64 u64Magic, u64 u64Cr3, u64* pu64Pid = nullptr) const;

    // Outcome accounting (called by the exit handlers / hook paths after a
    // gate passed; no hot-path locks inside the Should_* predicates).
    void Record_Arm()    { Arm_Counter_Add(); }
    void Record_Hijack() { Hijack_Counter_Add(); }
    void Record_Reject() { Reject_Counter_Add(); }

    u64 Evade_Arms() const;
    u64 Evade_Hijacks() const;
    u64 Evade_Rejected() const;

private:
    EvadeConfig m_oConfig = {};
    // mutable: Should_Arm/Should_Hijack are const (predicates, not actions)
    // but still need to take this lock to copy m_oConfig out safely - see
    // Set_Config/Should_Arm in evade.cpp.
    mutable KSPIN_LOCK m_oLock = {};
    u64 m_u64Arms = 0;
    u64 m_u64Hijacks = 0;
    u64 m_u64Rejected = 0;

    void Arm_Counter_Add();
    void Hijack_Counter_Add();
    void Reject_Counter_Add();
};

Evade& Evade();

} // namespace animus::evade
