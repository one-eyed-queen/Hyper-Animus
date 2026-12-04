// SPDX-License-Identifier: MIT
#include "hypervisor.hpp"
#include "vcpu.hpp"
#include "backend/backend_factory.hpp"
#include "backend/virtualization.hpp"
#include "../platform/cpu/cpuid.hpp"
#include "../platform/cpu/vendor_detect.hpp"
#include "../platform/memory/pool.hpp"
#include "../platform/smp/smp.hpp"
#include "../platform/codex/codex.hpp"
#include "../arch/x86/cpuid_defs.hpp"
#include "debug/debug_state.hpp"
#include "emulate/syscall_log.hpp"
#include "process/process_track.hpp"

namespace animus {

// --------------------------------------------------------------------------
struct DpcArg {
    Animus* pEngine;
};

// --------------------------------------------------------------------------
// Per-LP enable phase: Enable_On_Cpu + Setup_Vcpu.
Status Animus::Dpc_Enable(u32 u32LpIndex, void* pArg) {
    auto& rEng = *static_cast<DpcArg*>(pArg)->pEngine;

    Vcpu* pVcpu = rEng.Get_Vcpu(u32LpIndex);
    if (!pVcpu) {
        ANIMUS_ERR("[LP %u] no Vcpu slot", u32LpIndex);
        return Status::FAILED;
    }

    pVcpu->u32Index = u32LpIndex;
    pVcpu->pBackend = rEng.m_pBackend;
    pVcpu->eState   = VcpuState::ENABLING;

    const Status eEnable = rEng.m_pBackend->Enable_On_Cpu();
    if (eEnable != Status::OK) {
        pVcpu->szBringUpResult = Status_Name(eEnable);
        pVcpu->eState = VcpuState::IDLE;
        ANIMUS_WARN("[LP %u] Enable_On_Cpu -> %s", u32LpIndex, Status_Name(eEnable));
        return eEnable;
    }

    const Status eSetup = rEng.m_pBackend->Setup_Vcpu(*pVcpu);
    if (eSetup != Status::OK) {
        pVcpu->szBringUpResult = Status_Name(eSetup);
        rEng.m_pBackend->Disable_On_Cpu(*pVcpu);
        pVcpu->eState = VcpuState::IDLE;
        ANIMUS_WARN("[LP %u] Setup_Vcpu -> %s", u32LpIndex, Status_Name(eSetup));
        return eSetup;
    }

    pVcpu->eState          = VcpuState::ACTIVE;
    pVcpu->szBringUpResult = "ok";
    ANIMUS_DEBUG("[LP %u] ready", u32LpIndex);
    return Status::OK;
}

// Per-LP disable phase.
Status Animus::Dpc_Disable(u32 u32LpIndex, void* pArg) {
    auto& rEng = *static_cast<DpcArg*>(pArg)->pEngine;

    Vcpu* pVcpu = rEng.Get_Vcpu(u32LpIndex);
    if (pVcpu && pVcpu->eState == VcpuState::ACTIVE) {
        pVcpu->eState = VcpuState::STOPPING;
        rEng.m_pBackend->Disable_On_Cpu(*pVcpu);
        pVcpu->eState       = VcpuState::IDLE;
        ANIMUS_DEBUG("[LP %u] disabled", u32LpIndex);
    }
    return Status::OK;
}

// --------------------------------------------------------------------------
Status Animus::Alloc_Vcpus() {
    m_aVcpus = static_cast<Vcpu*>(mem::Pool_Alloc(sizeof(Vcpu) * m_cLps));
    if (!m_aVcpus) {
        ANIMUS_ERR("failed to allocate Vcpu array (%u LPs)", m_cLps);
        return Status::OUT_OF_MEMORY;
    }
    RtlZeroMemory(m_aVcpus, sizeof(Vcpu) * m_cLps);
    for (u32 i = 0; i < m_cLps; ++i)
        KeInitializeSpinLock(&m_aVcpus[i].oHwBpLock);
    return Status::OK;
}

void Animus::Free_Vcpus() {
    mem::Pool_Free(m_aVcpus);
    m_aVcpus = nullptr;
}

// --------------------------------------------------------------------------
Vcpu* Animus::Get_Vcpu(u32 u32Index) {
    if (!m_aVcpus || u32Index >= m_cLps)
        return nullptr;
    return &m_aVcpus[u32Index];
}

// --------------------------------------------------------------------------
Status Animus::Init() {
    ANIMUS_TRACE_FN();

    if (m_pBackend) {
        ANIMUS_WARN("Init() called twice; ignoring");
        return Status::ALREADY_RUNNING;
    }

    const auto oId = cpu::Cpuid(x86::CPUID_VENDOR);
    ANIMUS_DEBUG("CPUID.0: max_leaf=%u vendor=%.4s%.4s%.4s",
              oId.u32Eax,
              reinterpret_cast<const char*>(&oId.u32Ebx),
              reinterpret_cast<const char*>(&oId.u32Edx),
              reinterpret_cast<const char*>(&oId.u32Ecx));

    m_eVendor = cpu::Detect_Vendor();
    switch (m_eVendor) {
    case Vendor::INTEL: ANIMUS_INFO("vendor: Intel (VT-x path)"); break;
    case Vendor::AMD:   ANIMUS_INFO("vendor: AMD (SVM path)");    break;
    default:
        ANIMUS_ERR("unrecognised CPU vendor");
        return Status::NOT_SUPPORTED;
    }

    if (cpu::Hypervisor_Present()) {
        const auto oHv = cpu::Cpuid(x86::CPUID_HV_VENDOR);
        ANIMUS_WARN("another hypervisor present (CPUID.1:ECX[31]=1); "
                 "vendor=%.4s%.4s%.4s",
                 reinterpret_cast<const char*>(&oHv.u32Ebx),
                 reinterpret_cast<const char*>(&oHv.u32Ecx),
                 reinterpret_cast<const char*>(&oHv.u32Edx));
    }

    m_pBackend = Create_Backend(m_eVendor);
    if (!m_pBackend) {
        ANIMUS_ERR("Create_Backend returned null for vendor %d", (int)m_eVendor);
        return Status::NOT_SUPPORTED;
    }

    const Status eProbe = m_pBackend->Probe();
    if (eProbe != Status::OK) {
        ANIMUS_ERR("backend probe failed: %s", Status_Name(eProbe));
        m_pBackend = nullptr;
        return eProbe;
    }
    ANIMUS_INFO("backend '%s' ready", m_pBackend->Name());

    m_cLps = smp::Get_Lp_Count();
    ANIMUS_INFO("logical processors: %u", m_cLps);

    const Status eAlloc = Alloc_Vcpus();
    if (eAlloc != Status::OK)
        return eAlloc;

    // DebugController backs IOCTL_DEBUG_BREAK/CONTINUE/STATUS and the
    // per-LP halted-task dispatch; without this call it silently no-ops
    // (m_u32LpCount stays 0) instead of ever actually halting anything.
    const Status eDbg = debug::Debug_Ctrl().Init(m_cLps);
    if (eDbg != Status::OK) {
        ANIMUS_ERR("DebugController::Init failed: %s", Status_Name(eDbg));
        return eDbg;
    }

    const Status eSyscallLog = emulate::Syscall_Log().Init();
    if (eSyscallLog != Status::OK) {
        ANIMUS_ERR("SyscallLog::Init failed: %s", Status_Name(eSyscallLog));
        return eSyscallLog;
    }

    const Status eProcTrack = process::Process_Track().Init();
    if (eProcTrack != Status::OK) {
        ANIMUS_ERR("ProcessTrack::Init failed: %s", Status_Name(eProcTrack));
        return eProcTrack;
    }

    ANIMUS_INFO("init complete");
    return Status::OK;
}

// --------------------------------------------------------------------------
Status Animus::Start() {
    ANIMUS_TRACE_FN();

    if (!m_pBackend || !m_aVcpus) {
        ANIMUS_ERR("Start() called before Init()");
        return Status::FAILED;
    }
    if (m_bRunning) {
        ANIMUS_WARN("Start() called while already running");
        return Status::ALREADY_RUNNING;
    }

    const u32 u32Lps = m_cLps;
    const u32 cbResults = sizeof(Status) * u32Lps;
    auto* aResults = static_cast<Status*>(mem::Pool_Alloc(cbResults));
    if (!aResults) {
        ANIMUS_ERR("failed to allocate result array for %u LPs", u32Lps);
        return Status::OUT_OF_MEMORY;
    }
    RtlZeroMemory(aResults, cbResults);

    DpcArg oArg = { this };
    smp::Broadcast_Dpc(Dpc_Enable, &oArg, aResults);

    u32 u32Failed = 0;
    for (u32 i = 0; i < u32Lps; ++i) {
        if (aResults[i] != Status::OK) {
            ANIMUS_WARN("LP %u bring-up: %s",
                     i, Get_Vcpu(i) ? Get_Vcpu(i)->szBringUpResult : "?");
            ++u32Failed;
        }
    }

    mem::Pool_Free(aResults);

    if (u32Failed > 0) {
        ANIMUS_ERR("%u / %u LPs failed; rolling back", u32Failed, u32Lps);
        smp::Broadcast_Dpc(Dpc_Disable, &oArg, nullptr);
        return Status::FAILED;
    }

    m_bRunning = true;
    ANIMUS_INFO("all %u LPs active", u32Lps);
    return Status::OK;
}

// --------------------------------------------------------------------------
void Animus::Stop() {
    ANIMUS_TRACE_FN();

    if (m_bRunning && m_pBackend) {
        DpcArg oArg = { this };
        smp::Broadcast_Dpc(Dpc_Disable, &oArg, nullptr);
        m_bRunning = false;
        ANIMUS_INFO("all LPs stopped");
    }

    debug::Debug_Ctrl().Destroy();
    emulate::Syscall_Log().Destroy();
    process::Process_Track().Destroy();

    if (m_pBackend)
        m_pBackend->Destroy_Global_Resources();

    Free_Vcpus();
    m_pBackend = nullptr;
    m_cLps     = 0;
}

// --------------------------------------------------------------------------
Animus& Yggdrasil() {
    static Animus g_Yggdrasil;
    return g_Yggdrasil;
}

} // namespace animus
