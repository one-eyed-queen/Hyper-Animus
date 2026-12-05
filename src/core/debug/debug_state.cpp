// SPDX-License-Identifier: MIT
#include "debug_state.hpp"
#include "../../platform/memory/pool.hpp"
#include "../../platform/apic/apic.hpp"
#include "../../platform/irql_guard.hpp"
#include "../../platform/codex/codex.hpp"

namespace animus::debug {

static DebugController g_oCtrl;

DebugController& Debug_Ctrl() { return g_oCtrl; }

Status DebugController::Init(u32 u32LpCount) {
    if (u32LpCount == 0 || u32LpCount > MAX_LP_COUNT)
        return Status::FAILED;

    m_aStates = static_cast<LpDebugState*>(
        mem::Pool_Alloc(u32LpCount * sizeof(LpDebugState)));
    if (!m_aStates)
        return Status::OUT_OF_MEMORY;

    RtlZeroMemory(m_aStates, u32LpCount * sizeof(LpDebugState));
    for (u32 i = 0; i < u32LpCount; ++i)
        m_aStates[i].u32CoreId = i;

    m_u32LpCount = u32LpCount;
    m_u32Broken  = 0;
    KeInitializeEvent(&m_oStopEvent, SynchronizationEvent, FALSE);
    KeInitializeSpinLock(&m_oStopLock);
    return Status::OK;
}

void DebugController::Destroy() {
    Continue_All();
    if (m_aStates) {
        mem::Pool_Free(m_aStates);
        m_aStates = nullptr;
    }
    m_u32LpCount = 0;
}

Status DebugController::Break_All() {
    if (m_u32Broken)
        return Status::OK;

    InterlockedExchange(reinterpret_cast<volatile long*>(
        const_cast<volatile u32*>(&m_u32Broken)), 1);

    // exclude the calling LP (the control processor) so
    // it keeps running Windows/IOCTL dispatch and can issue
    // IOCTL_DEBUG_CONTINUE later. Everyone else is a real target of the
    // NMI broadcast below and gets halted.
    const u32 u32SelfCore = static_cast<u32>(KeGetCurrentProcessorNumberEx(nullptr));
    const u64 u64Now = KeQueryInterruptTime();

    for (u32 i = 0; i < m_u32LpCount; ++i) {
        if (i == u32SelfCore)
            continue;
        m_aStates[i].u64HaltStartTick = u64Now;
        InterlockedExchange(reinterpret_cast<volatile long*>(
            const_cast<volatile u32*>(&m_aStates[i].u32Halted)), 1);
    }

    apic::Send_Nmi_All_Ex_Self();

    // u64Rip/u64Cr3 unknown here - Break_All() runs on whatever LP issued
    // the IOCTL, not the one that actually stops. The caller follows up
    // with GET_TRAP_FRAME once Wait_For_Stop returns.
    Report_Stop(u32SelfCore, StopReason::MANUAL, 0, 0);
    return Status::OK;
}

void DebugController::Continue_All() {
    for (u32 i = 0; i < m_u32LpCount; ++i) {
        InterlockedExchange(reinterpret_cast<volatile long*>(
            const_cast<volatile u32*>(&m_aStates[i].u32Halted)), 0);
    }
    InterlockedExchange(reinterpret_cast<volatile long*>(
        const_cast<volatile u32*>(&m_u32Broken)), 0);
}

void DebugController::Continue_One(u32 u32CoreId) {
    if (u32CoreId >= m_u32LpCount) return;
    InterlockedExchange(reinterpret_cast<volatile long*>(
        const_cast<volatile u32*>(&m_aStates[u32CoreId].u32Halted)), 0);
}

Status DebugController::Dispatch_Task(u32 u32CoreId, HaltedTask eTask, u64 u64Param) {
    if (u32CoreId >= m_u32LpCount)
        return Status::FAILED;
    if (!m_aStates[u32CoreId].u32Halted)
        return Status::FAILED;

    auto& slot = m_aStates[u32CoreId].oTask;
    slot.eTask    = eTask;
    slot.u64Param = u64Param;
    slot.u32Done  = 0;
    InterlockedExchange(reinterpret_cast<volatile long*>(
        const_cast<volatile u32*>(&slot.u32Ready)), 1);
    return Status::OK;
}

Status DebugController::Broadcast_Task(HaltedTask eTask, u64 u64Param) {
    for (u32 i = 0; i < m_u32LpCount; ++i) {
        if (m_aStates[i].u32Halted) {
            auto& slot = m_aStates[i].oTask;
            slot.eTask    = eTask;
            slot.u64Param = u64Param;
            slot.u32Done  = 0;
            InterlockedExchange(reinterpret_cast<volatile long*>(
                const_cast<volatile u32*>(&slot.u32Ready)), 1);
        }
    }
    return Status::OK;
}

HaltedTaskSlot* DebugController::Check_Task(u32 u32CoreId) {
    if (u32CoreId >= m_u32LpCount) return nullptr;
    auto& slot = m_aStates[u32CoreId].oTask;
    if (slot.u32Ready)
        return &slot;
    return nullptr;
}

void DebugController::Complete_Task(u32 u32CoreId) {
    if (u32CoreId >= m_u32LpCount) return;
    auto& slot = m_aStates[u32CoreId].oTask;
    InterlockedExchange(reinterpret_cast<volatile long*>(
        const_cast<volatile u32*>(&slot.u32Ready)), 0);
    InterlockedExchange(reinterpret_cast<volatile long*>(
        const_cast<volatile u32*>(&slot.u32Done)), 1);
}

LpDebugState* DebugController::Get_State(u32 u32CoreId) {
    if (u32CoreId >= m_u32LpCount) return nullptr;
    return &m_aStates[u32CoreId];
}

void DebugController::Report_Stop(u32 u32CoreId, StopReason eReason,
                                   u64 u64Rip, u64 u64Cr3) {
    // See platform/irql_guard.hpp. Called from the #DB single-step path,
    // which can arrive above DISPATCH_LEVEL like any other exit-path code.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("debug: skipping stop report - host IRQL above DISPATCH_LEVEL");
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oStopLock, &oldIrql);
    m_oLastStop = StopInfo{ u32CoreId, eReason, u64Rip, u64Cr3 };
    KeReleaseSpinLock(&m_oStopLock, oldIrql);
    KeSetEvent(&m_oStopEvent, IO_NO_INCREMENT, FALSE);
}

Status DebugController::Wait_For_Stop(StopInfo& rOut, u32 u32TimeoutMs) {
    LARGE_INTEGER liTimeout;
    PLARGE_INTEGER pTimeout = nullptr;
    if (u32TimeoutMs != 0) {
        liTimeout.QuadPart = -static_cast<i64>(u32TimeoutMs) * 10'000ll;
        pTimeout = &liTimeout;
    }
    const NTSTATUS eWait = KeWaitForSingleObject(&m_oStopEvent, Executive,
                                                  KernelMode, FALSE, pTimeout);
    if (eWait == STATUS_TIMEOUT)
        return Status::TIMEOUT;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oStopLock, &oldIrql);
    rOut = m_oLastStop;
    KeReleaseSpinLock(&m_oStopLock, oldIrql);
    return Status::OK;
}

} // namespace animus::debug
