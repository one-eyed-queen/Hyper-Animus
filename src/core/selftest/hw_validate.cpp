// SPDX-License-Identifier: MIT
#include "hw_validate.hpp"

#include "../hypervisor.hpp"
#include "../vcpu.hpp"
#include "../backend/virtualization.hpp"
#include "../slat.hpp"
#include "../hook/hook.hpp"
#include "../hypercall/hypercall.hpp"
#include "../../arch/intel/ept/ept.hpp"
#include "../../arch/amd/npt/npt.hpp"
#include "../../platform/memory/contiguous.hpp"
#include "../../platform/codex/codex.hpp"

#include <ntddk.h>

namespace animus::selftest {

namespace {

inline void Report(HwReportFn pfnReport, void* pCtx, bool bSkipped, bool bOk,
                    const char* pszName) {
    pfnReport(pCtx, bSkipped, bOk, pszName);
}

// ---------------------------------------------------------------------------
// hw.vendor_probe
//
// Probe() isn't a pure query - it rebuilds the backend's own EPT/NPT
// identity map, re-inits HookManager (frees live shadow pages first), and
// re-inits the three spinlocks shared with the exit handlers. Fine while
// stopped (Init() already does this once at DriverEntry); gated on
// !Is_Running() so it can't reinit a lock the exit handler is mid-
// acquiring or tear down a map a running guest still resolves through.
void Check_Vendor_Probe(Animus& rEngine, bool bRunning, HwReportFn pfnReport, void* pCtx) {
    static constexpr const char* NAME = "hw.vendor_probe";

    if (bRunning) {
        ANIMUS_INFO("selftest: %s skipped (hypervisor running - Probe() would "
                    "rebuild the live backend's identity map and locks)", NAME);
        Report(pfnReport, pCtx, true, false, NAME);
        return;
    }

    IVirtualization* pBackend = rEngine.Backend();
    if (!pBackend) {
        Report(pfnReport, pCtx, false, false, NAME);
        return;
    }

    const Status eProbe = pBackend->Probe();
    Report(pfnReport, pCtx, false, eProbe == Status::OK, NAME);
}

// ---------------------------------------------------------------------------
// hw.enable_disable_cycle
//
// Enable_On_Cpu() then Disable_On_Cpu(), no Setup_Vcpu() in between, pinned
// to the current LP so the two calls can't straddle LPs. oVcpu is a fresh
// zero-init Vcpu (pVendorState stays null), which is exactly the branch
// both backends' Disable_On_Cpu take for "enabled but never reached
// VMLAUNCH" - never the Asm_Vmcall()+Free_*_State() path.
//
// Asymmetric by vendor: Intel's Enable_On_Cpu doesn't run VMXON (that's
// inside Setup_Vcpu) - this only proves CR0/CR4/FEATURE_CONTROL are
// satisfiable, not that VMXON/VMXOFF actually ran. AMD's EFER.SVME really
// is the whole enable step, so the SVM side is a true round trip.
//
// Gated on !Is_Running(): on a live LP the real Vcpu's pVendorState is
// non-null, but Disable_On_Cpu here runs on our throwaway Vcpu and would
// still take the "just clear the bit" branch - clearing CR4.VMXE/EFER.SVME
// out from under a running guest. Emergency_Devirtualize checks that same
// bit to decide whether to VMXOFF on a crash; desyncing it could make the
// bugcheck failsafe skip a VMXOFF it needs.
void Check_Enable_Disable_Cycle(Animus& rEngine, bool bRunning, HwReportFn pfnReport, void* pCtx) {
    static constexpr const char* NAME = "hw.enable_disable_cycle";

    if (bRunning) {
        ANIMUS_INFO("selftest: %s skipped (hypervisor running - Disable_On_Cpu "
                    "on a throwaway Vcpu would clear CR4.VMXE/EFER.SVME on a "
                    "live, still-virtualised LP)", NAME);
        Report(pfnReport, pCtx, true, false, NAME);
        return;
    }

    IVirtualization* pBackend = rEngine.Backend();
    if (!pBackend) {
        Report(pfnReport, pCtx, false, false, NAME);
        return;
    }

    // Pin so Enable_On_Cpu/Disable_On_Cpu can't straddle two LPs.
    PROCESSOR_NUMBER oProcNum = {};
    KeGetCurrentProcessorNumberEx(&oProcNum);

    GROUP_AFFINITY oTarget   = {};
    GROUP_AFFINITY oPrevious = {};
    oTarget.Mask  = static_cast<KAFFINITY>(1) << oProcNum.Number;
    oTarget.Group = oProcNum.Group;
    KeSetSystemGroupAffinityThread(&oTarget, &oPrevious);

    Vcpu oVcpu{};  // pVendorState == nullptr: Setup_Vcpu never ran on this one.

    const Status eEnable = pBackend->Enable_On_Cpu();
    // Unconditional - must leave the LP as found either way.
    pBackend->Disable_On_Cpu(oVcpu);

    KeRevertToUserGroupAffinityThread(&oPrevious);

    Report(pfnReport, pCtx, false, eEnable == Status::OK, NAME);
}

// ---------------------------------------------------------------------------
// hw.slat_identity_map
//
// Throwaway EptSlat/NptSlat, independent of the backend's real m_oEpt/
// m_oNpt - never touches a live mapping or shared lock, so no Is_Running()
// gate needed.
void Check_Slat_Identity_Map(Animus& rEngine, HwReportFn pfnReport, void* pCtx) {
    static constexpr const char* NAME = "hw.slat_identity_map";

    const Vendor eVendor = rEngine.Current_Vendor();
    Status eBuild = Status::NOT_SUPPORTED;

    if (eVendor == Vendor::INTEL) {
        intel::EptSlat oSlat;
        eBuild = oSlat.Build_Identity_Map();
        oSlat.Release();
    } else if (eVendor == Vendor::AMD) {
        amd::NptSlat oSlat;
        eBuild = oSlat.Build_Identity_Map();
        oSlat.Release();
    } else {
        Report(pfnReport, pCtx, false, false, NAME);
        return;
    }

    Report(pfnReport, pCtx, false, eBuild == Status::OK, NAME);
}

// ---------------------------------------------------------------------------
// hw.live_shadow_hook
//
// Only meaningful while running - Add_Shadow_Hook/Remove_Hook mutate the
// live hook table and SLAT. Targets a page this function allocates and
// frees itself, never any real guest page.
void Check_Live_Shadow_Hook(Animus& rEngine, bool bRunning, HwReportFn pfnReport, void* pCtx) {
    static constexpr const char* NAME = "hw.live_shadow_hook";

    if (!bRunning) {
        ANIMUS_INFO("selftest: %s skipped (hypervisor not running)", NAME);
        Report(pfnReport, pCtx, true, false, NAME);
        return;
    }

    IVirtualization* pBackend = rEngine.Backend();
    hook::HookManager* pHm = pBackend ? pBackend->Hook_Manager() : nullptr;
    if (!pHm) {
        // No EPT/NPT on this backend - unsupported, not skipped.
        Report(pfnReport, pCtx, false, false, NAME);
        return;
    }

    void* pTestPage = mem::Contiguous_Alloc(PAGE_SIZE);
    if (!pTestPage) {
        Report(pfnReport, pCtx, false, false, NAME);
        return;
    }
    // Filler only, never executed - just needs to be a valid page.
    RtlFillMemory(pTestPage, PAGE_SIZE, 0xCC);
    const Paddr paTest = mem::Virt_To_Phys(pTestPage);

    bool bOk = false;
    const Status eAdd = pHm->Add_Shadow_Hook(paTest, pTestPage);
    if (eAdd == Status::OK) {
        const Status eRemove = pHm->Remove_Hook(paTest);
        bOk = (eRemove == Status::OK);
    }

    mem::Contiguous_Free(pTestPage);
    Report(pfnReport, pCtx, false, bOk, NAME);
}

// ---------------------------------------------------------------------------
// hw.live_event_injection - always skipped. Vmx_Inject_Db/Svm_Inject_Db
// just write the VM-entry interruption-info field, consumed on the next
// VM-entry - confirming guest-side delivery needs a guest-resident
// observer that doesn't exist yet.
void Check_Live_Event_Injection(HwReportFn pfnReport, void* pCtx) {
    static constexpr const char* NAME = "hw.live_event_injection";
    ANIMUS_INFO("selftest: %s skipped (needs a guest-side observer to confirm "
                "delivery; no existing IOCTL-reachable mechanism for that)", NAME);
    Report(pfnReport, pCtx, true, false, NAME);
}

// ---------------------------------------------------------------------------
// hw.live_hypercall_ping
//
// No generic "issue VMCALL with a chosen code" primitive exists - just
// Asm_Vmcall/Asm_Vmmcall (hardcoded teardown) and Flush_Slat_On_This_Lp
// (hardcoded HC_FLUSH_EPT). Uses the latter: a real keyed VMCALL round
// trip through hcall::Dispatch, not literally HC_PING but proving the same
// path. Note: on a SLAT-less backend this reports HCR_NOT_SUPPORTED as a
// failure even though dispatch itself is fine.
//
// Gated on Is_Running() - VMCALL/VMMCALL outside VMX/SVM operation is #UD.
void Check_Live_Hypercall_Ping(bool bRunning, HwReportFn pfnReport, void* pCtx) {
    static constexpr const char* NAME = "hw.live_hypercall_ping";

    if (!bRunning) {
        ANIMUS_INFO("selftest: %s skipped (hypervisor not running - VMCALL/"
                    "VMMCALL outside VMX/SVM operation is #UD, not a "
                    "graceful failure)", NAME);
        Report(pfnReport, pCtx, true, false, NAME);
        return;
    }

    const u64 u64Result = hcall::Flush_Slat_On_This_Lp();
    Report(pfnReport, pCtx, false, u64Result == hcall::HCR_OK, NAME);
}

} // namespace

void Run_Hardware_Checks(void* pCtx, HwReportFn pfnReport) {
    PAGED_CODE();

    Animus& rEngine = Yggdrasil();
    const bool bRunning = rEngine.Is_Running();

    Check_Vendor_Probe(rEngine, bRunning, pfnReport, pCtx);
    Check_Enable_Disable_Cycle(rEngine, bRunning, pfnReport, pCtx);
    Check_Slat_Identity_Map(rEngine, pfnReport, pCtx);
    Check_Live_Shadow_Hook(rEngine, bRunning, pfnReport, pCtx);
    Check_Live_Event_Injection(pfnReport, pCtx);
    Check_Live_Hypercall_Ping(bRunning, pfnReport, pCtx);
}

} // namespace animus::selftest
