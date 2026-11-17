// SPDX-License-Identifier: MIT
#include "shapeshift.hpp"
#include "../../platform/codex/codex.hpp"
#include <intrin.h>

namespace animus::spoof {

Status Shapeshift::Init(filter::CpuidFilter* pCpuidFilter) {
    if (!pCpuidFilter) return Status::FAILED;
    m_pCpuid = pCpuidFilter;

    // Default config: just the basics (HV bit + vendor already registered elsewhere).
    m_oConfig = {};
    m_oConfig.bActive = true;
    m_oConfig.oCpuid.bHideHypervisor = true;
    m_oConfig.oCpuid.bSpoofVendor = true;
    m_oConfig.oCpuid.bHideVmxSvm = true;
    m_oConfig.oCpuid.bHidePerfMon = true;
    m_oConfig.oCpuid.bClampMaxLeaf = false;
    m_oConfig.oCpuid.bHideDebugFeatures = false;
    m_oConfig.oCr.bEnabled = false;
    m_oConfig.oDr.bEnabled = false;
    m_oConfig.eTscMode = TscMode::PASSTHROUGH;
    m_oConfig.i64TscOffset = 0;

    return Status::OK;
}

void Shapeshift::Apply_Config(const ShapeshiftConfig& rConfig) {
    m_oConfig = rConfig;
    if (m_oConfig.bActive)
        Register_Cpuid_Filters();
}

void Shapeshift::Register_Cpuid_Filters() {
    if (!m_pCpuid || !m_oConfig.bActive) return;

    // Hide VMX (Intel) and SVM (AMD) CPUID bits.
    if (m_oConfig.oCpuid.bHideVmxSvm) {
        m_pCpuid->Register(1, filter::CpuidFilter::SUBLEAF_ANY,
                           Filter_Hide_Vmx_Svm, this);
        m_pCpuid->Register(0x80000001, filter::CpuidFilter::SUBLEAF_ANY,
                           Filter_Hide_Vmx_Svm, this);
    }

    // Clamp max CPUID leaf.
    if (m_oConfig.oCpuid.bClampMaxLeaf) {
        m_pCpuid->Register(0, filter::CpuidFilter::SUBLEAF_ANY,
                           Filter_Clamp_Max_Leaf, this);
        m_pCpuid->Register(0x80000000, filter::CpuidFilter::SUBLEAF_ANY,
                           Filter_Clamp_Max_Leaf, this);
    }

    // Hide performance monitoring.
    if (m_oConfig.oCpuid.bHidePerfMon) {
        m_pCpuid->Register(0x0A, filter::CpuidFilter::SUBLEAF_ANY,
                           Filter_Hide_Perf_Mon, this);
    }

    // Hide debug features.
    if (m_oConfig.oCpuid.bHideDebugFeatures) {
        m_pCpuid->Register(1, filter::CpuidFilter::SUBLEAF_ANY,
                           Filter_Hide_Debug, this);
    }

    ANIMUS_INFO("Shapeshift: CPUID filters registered (hideVmxSvm=%u clamp=%u perfMon=%u debug=%u)",
             m_oConfig.oCpuid.bHideVmxSvm, m_oConfig.oCpuid.bClampMaxLeaf,
             m_oConfig.oCpuid.bHidePerfMon, m_oConfig.oCpuid.bHideDebugFeatures);
}

bool Shapeshift::Handle_Hv_Leaf_Range(u32 u32Leaf, filter::CpuidResult& rResult) const {
    if (!m_oConfig.bActive || !m_oConfig.oCpuid.bZeroHvLeafRange)
        return false;
    if (u32Leaf < 0x40000000 || u32Leaf > 0x400000FF)
        return false;
    rResult = {};
    return true;
}

// --- CPUID filter callbacks ---

bool Shapeshift::Filter_Hide_Vmx_Svm(u32 u32Leaf, u32,
                                       filter::CpuidResult& rResult, void* pCtx, u64) {
    // Filters stay registered for the backend's lifetime (Register is now
    // idempotent), so each one gates on the live config instead of having
    // to be unregistered when Apply_Config turns spoofing off.
    const auto* pSelf = static_cast<const Shapeshift*>(pCtx);
    if (!pSelf || !pSelf->m_oConfig.bActive ||
        !pSelf->m_oConfig.oCpuid.bHideVmxSvm) return false;
    if (u32Leaf == 1) {
        rResult.u32Ecx &= ~(1u << 5);   // clear VMX bit
    } else if (u32Leaf == 0x80000001) {
        rResult.u32Ecx &= ~(1u << 2);   // clear SVM bit
    }
    return false;  // continue chain
}

bool Shapeshift::Filter_Clamp_Max_Leaf(u32 u32Leaf, u32,
                                         filter::CpuidResult& rResult, void* pCtx, u64) {
    auto* pSelf = static_cast<Shapeshift*>(pCtx);
    if (!pSelf || !pSelf->m_oConfig.bActive ||
        !pSelf->m_oConfig.oCpuid.bClampMaxLeaf) return false;
    if (u32Leaf == 0) {
        if (rResult.u32Eax > pSelf->m_oConfig.oCpuid.u32MaxBasicLeaf)
            rResult.u32Eax = pSelf->m_oConfig.oCpuid.u32MaxBasicLeaf;
    } else if (u32Leaf == 0x80000000) {
        if (rResult.u32Eax > pSelf->m_oConfig.oCpuid.u32MaxExtLeaf)
            rResult.u32Eax = pSelf->m_oConfig.oCpuid.u32MaxExtLeaf;
    }
    return false;
}

bool Shapeshift::Filter_Hide_Perf_Mon(u32 u32Leaf, u32,
                                        filter::CpuidResult& rResult, void* pCtx, u64) {
    const auto* pSelf = static_cast<const Shapeshift*>(pCtx);
    if (!pSelf || !pSelf->m_oConfig.bActive ||
        !pSelf->m_oConfig.oCpuid.bHidePerfMon) return false;
    if (u32Leaf == 0x0A) {
        // Zero out architectural performance monitoring info.
        // EAX[7:0] = version ID, EAX[15:8] = num counters, etc.
        rResult.u32Eax = 0;
        rResult.u32Ebx = 0;
        rResult.u32Ecx = 0;
        rResult.u32Edx = 0;
        return true;  // consumed
    }
    return false;
}

bool Shapeshift::Filter_Hide_Debug(u32 u32Leaf, u32,
                                     filter::CpuidResult& rResult, void* pCtx, u64) {
    const auto* pSelf = static_cast<const Shapeshift*>(pCtx);
    if (!pSelf || !pSelf->m_oConfig.bActive ||
        !pSelf->m_oConfig.oCpuid.bHideDebugFeatures) return false;
    if (u32Leaf == 1) {
        rResult.u32Edx &= ~(1u << 14);  // MCA (Machine Check Architecture) - not debug per se but can reveal
        rResult.u32Ecx &= ~(1u << 15);  // PDCM (Perf/Debug Capability MSR)
        rResult.u32Ecx &= ~(1u << 24);  // TSC-Deadline (timing related)
    }
    return false;
}

// --- CR shadow ---

bool Shapeshift::Get_Cr_Shadow(u64& ru64Cr0Mask, u64& ru64Cr0Shadow,
                                u64& ru64Cr4Mask, u64& ru64Cr4Shadow) const {
    // v8 audit, Shapeshift master-disable finding: bActive=false must
    // mean every subsystem is off, not just the CPUID filters - these
    // five accessors and Adjust_Tsc previously only checked their own
    // oCr.bEnabled/oDr.bEnabled/eTscMode, so a config with bActive=false
    // but a leftover CR/DR/TSC sub-config left them live.
    if (!m_oConfig.bActive) return false;
    if (!m_oConfig.oCr.bEnabled) return false;
    ru64Cr0Mask   = m_oConfig.oCr.u64Cr0HostMask;
    ru64Cr0Shadow = m_oConfig.oCr.u64Cr0Shadow;
    ru64Cr4Mask   = m_oConfig.oCr.u64Cr4HostMask;
    ru64Cr4Shadow = m_oConfig.oCr.u64Cr4Shadow;
    return true;
}

bool Shapeshift::Handle_Cr_Read(u32 u32CrNum, u64& ru64Value) const {
    if (!m_oConfig.bActive) return false;
    if (!m_oConfig.oCr.bEnabled) return false;

    if (u32CrNum == 0) {
        ru64Value = m_oConfig.oCr.u64Cr0Shadow;
        return true;
    }
    if (u32CrNum == 4) {
        ru64Value = m_oConfig.oCr.u64Cr4Shadow;
        return true;
    }
    return false;
}

bool Shapeshift::Handle_Cr_Write(u32 u32CrNum, u64 u64GuestValue, u64& ru64RealValue) const {
    if (!m_oConfig.bActive) return false;
    if (!m_oConfig.oCr.bEnabled) return false;

    if (u32CrNum == 0) {
        const u64 u64Mask = m_oConfig.oCr.u64Cr0HostMask;
        ru64RealValue = (u64GuestValue & ~u64Mask) | (m_oConfig.oCr.u64Cr0Shadow & u64Mask);
        return true;
    }
    if (u32CrNum == 4) {
        const u64 u64Mask = m_oConfig.oCr.u64Cr4HostMask;
        ru64RealValue = (u64GuestValue & ~u64Mask) | (m_oConfig.oCr.u64Cr4Shadow & u64Mask);
        return true;
    }
    return false;
}

// --- DR shadow ---

bool Shapeshift::Handle_Dr_Read(u32 u32DrNum, u64& ru64Value) const {
    if (!m_oConfig.bActive) return false;
    if (!m_oConfig.oDr.bEnabled) return false;

    if (u32DrNum <= 3) {
        ru64Value = m_oConfig.oDr.au64Dr[u32DrNum];
        return true;
    }
    if (u32DrNum == 6) {
        ru64Value = m_oConfig.oDr.u64Dr6;
        return true;
    }
    if (u32DrNum == 7) {
        ru64Value = m_oConfig.oDr.u64Dr7;
        return true;
    }
    return false;
}

bool Shapeshift::Handle_Dr_Write(u32 u32DrNum, u64 u64Value) {
    if (!m_oConfig.bActive) return false;
    if (!m_oConfig.oDr.bEnabled) return false;

    if (u32DrNum <= 3) {
        m_oConfig.oDr.au64Dr[u32DrNum] = u64Value;
        return true;
    }
    if (u32DrNum == 6) {
        m_oConfig.oDr.u64Dr6 = u64Value;
        return true;
    }
    if (u32DrNum == 7) {
        m_oConfig.oDr.u64Dr7 = u64Value;
        return true;
    }
    return false;
}

// --- TSC ---

u64 Shapeshift::Adjust_Tsc(u64 u64RealTsc) const {
    if (!m_oConfig.bActive) return u64RealTsc;
    switch (m_oConfig.eTscMode) {
    case TscMode::OFFSET:
        return static_cast<u64>(static_cast<i64>(u64RealTsc) + m_oConfig.i64TscOffset);
    case TscMode::SCALE: {
        // this unconditionally returned
        // u64RealTsc regardless of any configured ratio. Scales using the
        // same Q48 fixed-point format as VMCS_CTRL_TSC_MULTIPLIER_FULL
        // (value / 2^48 == the real ratio) so the software path here (used
        // when RDTSC/RDTSCP is intercepted) and the hardware path (used
        // when it isn't - see vmx_backend.cpp's Setup_Vcpu) report
        // consistent values for the same configured ratio. A plain 64-bit
        // multiply of two 64-bit values can overflow 64 bits, so this uses
        // _umul128 for the full 128-bit product rather than truncating.
        u64 u64High = 0;
        const u64 u64Low = _umul128(u64RealTsc, m_oConfig.u64TscScaleMul, &u64High);
        return (u64Low >> 48) | (u64High << 16);
    }
    case TscMode::PASSTHROUGH:
    default:
        return u64RealTsc;
    }
}

} // namespace animus::spoof
