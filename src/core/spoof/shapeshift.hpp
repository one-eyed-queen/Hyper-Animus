// SPDX-License-Identifier: MIT
//
// Shapeshift: hardware feature spoofing.
//
// Hides hypervisor presence from the guest by intercepting and modifying
// CPU feature queries, timing sources, and debug registers.
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../filter/filter.hpp"

namespace animus::spoof {

// TSC offsetting mode.
enum class TscMode : u8 {
    PASSTHROUGH = 0,   // guest sees real TSC (default, no overhead)
    OFFSET      = 1,   // guest TSC = host TSC + offset (hide VM entry/exit time)
    SCALE       = 2,   // guest TSC = host TSC * ratio (u64TscScaleMul, Q48 fixed point)
};

// CR shadow configuration. For VMX, the processor supports CR0/CR4 guest/host
// masks and read shadows natively. For SVM, we emulate by intercepting CR reads.
struct CrShadow {
    u64 u64Cr0Shadow;     // value guest sees for CR0
    u64 u64Cr0HostMask;   // bits controlled by hypervisor (1 = host-owned)
    u64 u64Cr4Shadow;     // value guest sees for CR4
    u64 u64Cr4HostMask;   // bits controlled by hypervisor
    bool bEnabled;
};

// DR (debug register) hiding. When enabled, DR reads return the shadow values
// instead of the real DRs, hiding hardware breakpoints set by the hypervisor.
struct DrShadow {
    u64 au64Dr[4];   // DR0-DR3 shadow values
    u64 u64Dr6;      // DR6 shadow
    u64 u64Dr7;      // DR7 shadow (guest sees this)
    bool bEnabled;
};

// CPUID spoofing beyond what CpuidFilter handles.
// These are additional leaf filters for deeper concealment.
struct CpuidSpoof {
    bool bHideHypervisor;     // clear ECX[31] on leaf 1 (already in CpuidFilter)
    bool bSpoofVendor;        // custom vendor on leaf 0x40000000 (already in CpuidFilter)
    bool bHideVmxSvm;         // clear ECX[5] (VMX) on leaf 1, ECX[2] (SVM) on leaf 0x80000001
    bool bClampMaxLeaf;       // clamp max CPUID leaf to hide extended leaves
    bool bHideDebugFeatures;  // hide CPUID debug/trace features (leaf 1 EDX[14] MCA, etc.)
    bool bHidePerfMon;        // hide architectural perf mon (leaf 0xA)
    // Debuggee transparency: zero every leaf in 0x40000000-0x400000FF (the
    // full hypervisor-reserved CPUID range, not just the single vendor
    // leaf) instead of the self-identifying "HyperAnimus" vendor string
    // bSpoofVendor produces. Mutually exclusive with bSpoofVendor - when
    // both are set, this one wins (handled before the normal filter
    // chain in the CPUID exit handler, not through CpuidFilter at all,
    // since its 16-slot table can't hold 256 individual leaf entries).
    bool bZeroHvLeafRange;
    u32  u32MaxBasicLeaf;     // if bClampMaxLeaf, report this as max basic leaf
    u32  u32MaxExtLeaf;       // if bClampMaxLeaf, report this as max extended leaf
};

// Master spoofing configuration.
struct ShapeshiftConfig {
    CpuidSpoof oCpuid;
    CrShadow   oCr;
    DrShadow   oDr;
    TscMode    eTscMode;
    i64        i64TscOffset;   // added to real TSC when mode=OFFSET
    // Multiplied against real TSC when mode=SCALE, Q48 fixed point (same
    // representation Intel's own VMCS TSC_MULTIPLIER field uses: value
    // divided by 2^48 is the actual ratio). 1ull << 48 == 1.0x. Defaults
    // to that identity ratio rather than 0 so a caller who sets
    // eTscMode=SCALE without also setting this doesn't get a reported
    // TSC of zero.
    u64        u64TscScaleMul = 1ull << 48;
    bool       bActive;        // master enable
};

class Shapeshift {
public:
    Status Init(filter::CpuidFilter* pCpuidFilter);

    void Apply_Config(const ShapeshiftConfig& rConfig);
    const ShapeshiftConfig& Config() const { return m_oConfig; }

    // --- CPUID spoofing (extends CpuidFilter) ---
    // Register all configured CPUID filters.
    void Register_Cpuid_Filters();

    // Built-in filter callbacks for CpuidFilter::Register().
    static bool Filter_Hide_Vmx_Svm(u32 u32Leaf, u32 u32Subleaf,
                                     filter::CpuidResult& rResult, void* pCtx, u64 u64GuestCr3);
    static bool Filter_Clamp_Max_Leaf(u32 u32Leaf, u32 u32Subleaf,
                                       filter::CpuidResult& rResult, void* pCtx, u64 u64GuestCr3);
    static bool Filter_Hide_Perf_Mon(u32 u32Leaf, u32 u32Subleaf,
                                      filter::CpuidResult& rResult, void* pCtx, u64 u64GuestCr3);
    static bool Filter_Hide_Debug(u32 u32Leaf, u32 u32Subleaf,
                                   filter::CpuidResult& rResult, void* pCtx, u64 u64GuestCr3);

    // Called from the CPUID exit handler before the normal CpuidFilter
    // chain. Returns true (and zeroes rResult) if bZeroHvLeafRange is set
    // and u32Leaf falls in the hypervisor-reserved range - the caller
    // should skip CpuidFilter::Apply entirely for this leaf in that case.
    bool Handle_Hv_Leaf_Range(u32 u32Leaf, filter::CpuidResult& rResult) const;

    // --- CR shadow ---
    // For VMX: write these to VMCS CR0/CR4 guest/host mask and read shadow fields.
    // Returns true if CR shadows are active.
    bool Get_Cr_Shadow(u64& ru64Cr0Mask, u64& ru64Cr0Shadow,
                       u64& ru64Cr4Mask, u64& ru64Cr4Shadow) const;

    // Handle a CR access exit. Returns the shadow value for reads, or validates
    // writes against the host mask. Returns true if handled (guest should not
    // see the real value).
    bool Handle_Cr_Read(u32 u32CrNum, u64& ru64Value) const;
    bool Handle_Cr_Write(u32 u32CrNum, u64 u64GuestValue, u64& ru64RealValue) const;

    // --- DR shadow ---
    bool Handle_Dr_Read(u32 u32DrNum, u64& ru64Value) const;
    bool Handle_Dr_Write(u32 u32DrNum, u64 u64Value);

    // --- TSC ---
    // v8 audit, Shapeshift master-disable finding: both backends' Setup_Vcpu
    // call Tsc_Mode() directly to decide whether to program hardware TSC
    // offset/scaling, bypassing bActive entirely (Adjust_Tsc's own bActive
    // check only covers the intercepted-RDTSC software path). Folding the
    // check in here instead of at every call site means bActive=false
    // reliably means PASSTHROUGH everywhere, including hardware state
    // written at VMLAUNCH time.
    i64  Tsc_Offset() const {
        return (m_oConfig.bActive && m_oConfig.eTscMode == TscMode::OFFSET)
                   ? m_oConfig.i64TscOffset : 0;
    }
    TscMode Tsc_Mode() const {
        return m_oConfig.bActive ? m_oConfig.eTscMode : TscMode::PASSTHROUGH;
    }
    // Q48 fixed point; 1ull << 48 (the struct's own default) == 1.0x. Only
    // meaningful when Tsc_Mode() == SCALE - callers write this straight to
    // VMCS_CTRL_TSC_MULTIPLIER_FULL, which uses the identical format.
    u64  Tsc_Scale_Mul() const { return m_oConfig.u64TscScaleMul; }

    // Adjust a TSC value for the guest (called from RDTSC/RDTSCP exit handlers).
    u64 Adjust_Tsc(u64 u64RealTsc) const;

private:
    ShapeshiftConfig       m_oConfig = {};
    filter::CpuidFilter*   m_pCpuid  = nullptr;
};

} // namespace animus::spoof
