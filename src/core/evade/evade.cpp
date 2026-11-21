// SPDX-License-Identifier: MIT
#include "evade.hpp"
#include "../process/process_track.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::evade {

static Evade g_oEvade;

Evade& Get_Evade() { return g_oEvade; }

// Set_Config (PASSIVE_LEVEL, via IOCTL) and Should_Arm/Should_Hijack
// (every LP's VM-exit path, already at DISPATCH_LEVEL) touched the same
// EvadeConfig struct with no synchronization at all - a
// multi-field struct copy is not atomic, so a reader could observe a
// torn mix of old and new field values (e.g. a new u64ActivationLeaf
// paired with a stale u64TargetPid). Guarded the same way the CPUID
// override list already is: the writer takes the raising
// KeAcquireSpinLock since it runs at PASSIVE_LEVEL; the readers take
// KeAcquireSpinLockAtDpcLevel since they're always already at
// DISPATCH_LEVEL by the time they're called, and only hold the lock long
// enough to copy the whole struct out before evaluating it.
Status Evade::Set_Config(const EvadeConfig& rCfg) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    m_oConfig = rCfg;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return Status::OK;
}

bool Evade::Should_Arm(u64 u64Leaf, u64 u64Cr3, u64* pu64Pid) const {
    EvadeConfig rCfg;
    KeAcquireSpinLockAtDpcLevel(&m_oLock);
    rCfg = m_oConfig;
    KeReleaseSpinLockFromDpcLevel(&m_oLock);
    if (!rCfg.bEnabled) return false;
    if (u64Leaf != rCfg.u64ActivationLeaf) return false;

    u64 u64PidNow = 0;
    const bool bTracked = process::Process_Track().Is_Tracked_Cr3(u64Cr3, &u64PidNow);

    if (rCfg.u64TargetPid == 0) {
        if (pu64Pid) *pu64Pid = 0;
        return true;
    }
    if (rCfg.u64TargetPid == ~0ull) {
        if (pu64Pid) *pu64Pid = u64PidNow;
        return bTracked && process::Process_Track().Is_Tracked_Pid(u64PidNow);
    }
    if (!bTracked || u64PidNow != rCfg.u64TargetPid) return false;
    if (pu64Pid) *pu64Pid = u64PidNow;
    return true;
}

bool Evade::Should_Hijack(u64 u64Magic, u64 u64Cr3, u64* pu64Pid) const {
    EvadeConfig rCfg;
    KeAcquireSpinLockAtDpcLevel(&m_oLock);
    rCfg = m_oConfig;
    KeReleaseSpinLockFromDpcLevel(&m_oLock);
    if (!rCfg.bEnabled) return false;
    if (u64Magic != rCfg.u64BypassMagic) return false;

    u64 u64PidNow = 0;
    const bool bTracked = process::Process_Track().Is_Tracked_Cr3(u64Cr3, &u64PidNow);

    if (rCfg.u64TargetPid == 0) {
        if (pu64Pid) *pu64Pid = 0;
        return true;
    }
    if (rCfg.u64TargetPid == ~0ull) {
        if (pu64Pid) *pu64Pid = u64PidNow;
        return bTracked && process::Process_Track().Is_Tracked_Pid(u64PidNow);
    }
    if (!bTracked || u64PidNow != rCfg.u64TargetPid) return false;
    if (pu64Pid) *pu64Pid = u64PidNow;
    return true;
}

// See platform/irql_guard.hpp. Skip = silent, harmless no-op counter bump.
void Evade::Arm_Counter_Add() {
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("evade: skipping arm-counter update - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    ++m_u64Arms;
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

void Evade::Hijack_Counter_Add() {
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("evade: skipping hijack-counter update - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    ++m_u64Hijacks;
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

void Evade::Reject_Counter_Add() {
    // No call site yet (Record_Reject unused) - guarded for consistency.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("evade: skipping reject-counter update - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    ++m_u64Rejected;
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

u64 Evade::Evade_Arms() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Arms = m_u64Arms;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Arms;
}

u64 Evade::Evade_Hijacks() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Hijacks = m_u64Hijacks;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Hijacks;
}

u64 Evade::Evade_Rejected() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Rejected = m_u64Rejected;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Rejected;
}

} // namespace animus::evade
