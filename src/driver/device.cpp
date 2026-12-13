// SPDX-License-Identifier: MIT
#include "device.hpp"
#include "ioctl.hpp"
#include "../core/hypervisor.hpp"
#include "../core/vcpu.hpp"
#include "../core/hook/hook.hpp"
#include "../core/backend/virtualization.hpp"
#include "../platform/codex/codex.hpp"
#include "../platform/cpu/vendor_detect.hpp"
#include "../platform/memory/guest_va.hpp"
#include "../platform/memory/pool.hpp"
#include "../core/debug/ktrap_frame.hpp"
#include "../core/debug/debug_state.hpp"
#include "../core/debug/callstack.hpp"
#include "../core/emulate/syscall_log.hpp"
#include "../core/emulate/after_scrub.hpp"
#include "../core/evade/evade.hpp"
#include "../core/spoof/smbios_wmi.hpp"
#include "../core/spoof/shapeshift.hpp"
#include "../core/serial/serial_log.hpp"
#include "../core/script/bytecode_slots.hpp"
#include "../core/script/expr.hpp"
#include "../core/disasm/insn.hpp"
#include "../core/idt/idt_guard.hpp"
#include "../core/trace/exit_trace.hpp"
#include "../core/process/process_track.hpp"
#include "../core/selftest/hw_validate.hpp"
#include "process_notify.hpp"
#include "../core/spoof/timing_jitter.hpp"

#include <ntstrsafe.h>
#include <wdmsec.h>

namespace animus::driver {

namespace {

PDEVICE_OBJECT g_pDevice = nullptr;

// validate DR7 condition/length before they ever reach
// a VMCS/VMCB write. DR7's RW and LEN fields are 2 bits each - an
// out-of-range value here would corrupt whichever adjacent field sits
// next to it once shifted into place. The execute-breakpoint length
// rule comes from the Intel SDM (Vol 3B, 17.2.4): if RW is 00
// (instruction execution), LEN must also be 00 (1 byte) - any other
// combination is undefined on real hardware.
bool Validate_Hw_Bp(u64 u64Addr, u32 u32Cond, u32 u32Len) {
    if (u32Cond > 3 || u32Len > 3)
        return false;
    if (u32Cond == ANIMUS_BP_EXEC && u32Len != ANIMUS_BP_LEN_1)
        return false;
    // Canonical-address check (sign-extension of bit 47): DR0-3 hold
    // linear addresses and the CPU #GPs on a non-canonical write in
    // 64-bit mode, so reject it here with a clean error instead.
    const u64 u64Top17 = u64Addr >> 47;
    if (u64Top17 != 0 && u64Top17 != 0x1FFFFull)
        return false;
    return true;
}

// Conditional hardware breakpoints need #DB intercepted so the condition
// can be evaluated in the vendor exit handler before the guest ever sees
// the exception. Ref-counted the same way the syscall hook owns #UD: the
// bit goes up on the first conditioned+enabled breakpoint armed anywhere
// in the system, down on the last one cleared. The exception-bitmap
// read-modify-write itself isn't additionally locked, matching this
// codebase's existing Enable/Disable_Syscall_Hook precedent - same
// accepted low-probability admin-races-with-admin window, not a new one.
volatile LONG g_lConditionedBpCount = 0;

void Adjust_Conditioned_Bp_Count(IVirtualization* pBackend, bool bHadCondition,
                                  bool bHasConditionNow) {
    if (!pBackend || bHadCondition == bHasConditionNow) return;
    if (bHasConditionNow) {
        if (InterlockedIncrement(&g_lConditionedBpCount) == 1)
            pBackend->Set_Exception_Bitmap(pBackend->Get_Exception_Bitmap() | (1u << 1));  // VECTOR_DB
    } else {
        if (InterlockedDecrement(&g_lConditionedBpCount) == 0)
            pBackend->Set_Exception_Bitmap(pBackend->Get_Exception_Bitmap() & ~(1u << 1));
    }
}

// Applies one breakpoint slot change to a specific VCPU under its own
// lock (this used to be a single array shared across
// every LP, with the target-VCPU parameter silently ignored). pszCondition
// null/empty = unconditional (clears any prior condition on this slot,
// same as a plain re-arm or CLEAR_HW_BP always has).
void Apply_Hw_Bp(Vcpu& rVcpu, u32 u32Slot, u64 u64Addr, u32 u32Cond,
                  u32 u32Len, bool bEnable, IVirtualization* pBackend = nullptr,
                  const char* pszCondition = nullptr) {
    const bool bHasConditionNow = bEnable && pszCondition && pszCondition[0] != '\0';
    KIRQL oOldIrql;
    KeAcquireSpinLock(&rVcpu.oHwBpLock, &oOldIrql);
    Vcpu::HwBreakpoint& rBp = rVcpu.aHwBp[u32Slot];
    const bool bHadCondition = rBp.bHasCondition;
    rBp.u64Address = u64Addr;
    rBp.u32Condition = u32Cond;
    rBp.u32Length = u32Len;
    rBp.bEnabled = bEnable;
    rBp.bHasCondition = bHasConditionNow;
    if (bHasConditionNow)
        RtlStringCbCopyA(rBp.acCondition, sizeof(rBp.acCondition), pszCondition);
    else
        rBp.acCondition[0] = '\0';
    rVcpu.u32DrDirty = 1;
    KeReleaseSpinLock(&rVcpu.oHwBpLock, oOldIrql);

    Adjust_Conditioned_Bp_Count(pBackend, bHadCondition, bHasConditionNow);
}

// Trampoline for animus::selftest::Run_Hardware_Checks - plain function
// pointer, not a lambda, since hw_validate.hpp stays driver-agnostic.
void Hw_Report_Cb(void* pCtx, bool bSkipped, bool bOk, const char* pszName) {
    auto* pOut = static_cast<AnimusSelfTestOut*>(pCtx);
    if (bSkipped) {
        ++pOut->u32Skipped;
        return;
    }
    if (bOk) {
        ++pOut->u32Passed;
    } else {
        ++pOut->u32Failed;
        if (pOut->aFirstFailure[0] == 0)
            RtlStringCchCopyA(pOut->aFirstFailure, sizeof(pOut->aFirstFailure), pszName);
    }
}

// ---- IRP handlers -----------------------------------------------------------

NTSTATUS On_Create_Close(PDEVICE_OBJECT pDevice, PIRP pIrp) {
    UNREFERENCED_PARAMETER(pDevice);
    ANIMUS_DEBUG("IRP_MJ_CREATE/CLOSE from PID %llu",
              (unsigned long long)(ULONG_PTR)PsGetCurrentProcessId());
    pIrp->IoStatus.Status      = STATUS_SUCCESS;
    pIrp->IoStatus.Information = 0;
    IoCompleteRequest(pIrp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS On_Device_Control(PDEVICE_OBJECT pDevice, PIRP pIrp) {
    UNREFERENCED_PARAMETER(pDevice);
    PIO_STACK_LOCATION pStack = IoGetCurrentIrpStackLocation(pIrp);

    const ULONG  ulCode    = pStack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG  ulInLen   = pStack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG  ulOutLen  = pStack->Parameters.DeviceIoControl.OutputBufferLength;
    void*        pBuf      = pIrp->AssociatedIrp.SystemBuffer;  // METHOD_BUFFERED

    NTSTATUS eNt       = STATUS_SUCCESS;
    ULONG    ulWritten = 0;

    ANIMUS_DEBUG("IOCTL code=0x%x in=%u out=%u", ulCode, ulInLen, ulOutLen);

    switch (ulCode) {

    // ---- PING: liveness check, no payload ----------------------------------
    case ANIMUS_IOCTL_PING:
        ANIMUS_INFO("IOCTL PING from PID %llu",
                 (unsigned long long)(ULONG_PTR)PsGetCurrentProcessId());
        break;

    // ---- STATUS: return engine state ---------------------------------------
    case ANIMUS_IOCTL_STATUS: {
        if (ulOutLen < sizeof(AnimusStatusOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto* pOut = static_cast<AnimusStatusOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));

        const Animus& rEng = Yggdrasil();
        pOut->u32ApiVersion = ANIMUS_API_VERSION;
        pOut->u32Vendor     = static_cast<u32>(rEng.Current_Vendor());
        pOut->u32LpCount    = rEng.Lp_Count();
        pOut->u32Flags      = rEng.Is_Running() ? ANIMUS_FLAG_RUNNING : 0u;
        if (cpu::Hypervisor_Present())
            pOut->u32Flags |= ANIMUS_FLAG_HV_NEST;

        // Backend name (may be null if Init() was not called yet).
        const char* szName = "none";
        // We ask the engine's status - no direct backend pointer exposed.
        // The backend name was logged at init; for now we embed the vendor name.
        switch (rEng.Current_Vendor()) {
        case Vendor::INTEL: szName = "Intel VT-x (VMX)"; break;
        case Vendor::AMD:   szName = "AMD-V (SVM)";      break;
        default:            szName = "unknown";           break;
        }
        RtlStringCchCopyA(pOut->szBackendName, sizeof(pOut->szBackendName), szName);
        RtlStringCchCopyA(pOut->szVersion,     sizeof(pOut->szVersion),     "0.1.0");

        ulWritten = sizeof(AnimusStatusOut);
        ANIMUS_DEBUG("STATUS: vendor=%u lps=%u flags=0x%x",
                  pOut->u32Vendor, pOut->u32LpCount, pOut->u32Flags);
        break;
    }

    // ---- START: bring hypervisor up on all LPs -----------------------------
    case ANIMUS_IOCTL_START: {
        if (ulOutLen < sizeof(AnimusStartOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto* pOut = static_cast<AnimusStartOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));

        ANIMUS_INFO("IOCTL START requested");
        const Status eStatus = Yggdrasil().Start();

        // Map our Status to an NTSTATUS for the output struct. NTSTATUS is a
        // signed LONG; the IOCTL ABI carries it as u32, so cast explicitly to
        // avoid the signed/unsigned conversion warning (C4245) under /W4 /WX.
        switch (eStatus) {
        case Status::OK:                 pOut->u32NtStatus = static_cast<u32>(STATUS_SUCCESS); break;
        case Status::ALREADY_RUNNING:    pOut->u32NtStatus = static_cast<u32>(STATUS_ALREADY_COMPLETE); break;
        case Status::OUT_OF_MEMORY:      pOut->u32NtStatus = static_cast<u32>(STATUS_INSUFFICIENT_RESOURCES); break;
        case Status::NOT_SUPPORTED:
        case Status::DISABLED_BY_FIRMWARE: pOut->u32NtStatus = static_cast<u32>(STATUS_NOT_SUPPORTED); break;
        default:                         pOut->u32NtStatus = static_cast<u32>(STATUS_UNSUCCESSFUL); break;
        }

        ulWritten = sizeof(AnimusStartOut);
        ANIMUS_INFO("IOCTL START result: %s (NTSTATUS=0x%x)",
                 Status_Name(eStatus), pOut->u32NtStatus);
        break;
    }

    // ---- STOP: tear down ---------------------------------------------------
    case ANIMUS_IOCTL_STOP:
        ANIMUS_INFO("IOCTL STOP requested");
        Yggdrasil().Stop();
        break;

    // ---- SET_LOG: adjust log verbosity at runtime --------------------------
    case ANIMUS_IOCTL_SET_LOG: {
        if (ulInLen < sizeof(AnimusSetLogIn)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto* pIn = static_cast<const AnimusSetLogIn*>(pBuf);
        const codex::Level eLevel = static_cast<codex::Level>(pIn->u32Level);
        codex::Set_Level(eLevel);
        ANIMUS_INFO("log level set to %s", codex::Level_Name(eLevel));
        break;
    }

    // ---- EXIT_STATS: per-VCPU exit counters ----------------------------------
    case ANIMUS_IOCTL_EXIT_STATS: {
        if (ulInLen < sizeof(AnimusExitStatsIn)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (ulOutLen < sizeof(AnimusExitStatsOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto* pIn  = static_cast<const AnimusExitStatsIn*>(pBuf);
        auto*       pOut = static_cast<AnimusExitStatsOut*>(pBuf);

        Vcpu* pVcpu = Yggdrasil().Get_Vcpu(pIn->u32VcpuIndex);
        if (!pVcpu) {
            eNt = STATUS_INVALID_PARAMETER;
            break;
        }
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u64Total = pVcpu->oExitStats.u64Total;
        const auto cReasons = static_cast<int>(ExitReason::EXIT_REASON_COUNT);
        for (int i = 0; i < cReasons && i < ANIMUS_MAX_EXIT_REASONS; ++i)
            pOut->au64Counts[i] = pVcpu->oExitStats.au64Counts[i];
        ulWritten = sizeof(AnimusExitStatsOut);
        break;
    }

    // ---- HOOK_WX: enforce W^X on a GPA range -----------------------------------
    case ANIMUS_IOCTL_HOOK_WX: {
        if (ulInLen < sizeof(AnimusHookWxIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pHm = Yggdrasil().Backend() ? Yggdrasil().Backend()->Hook_Manager() : nullptr;
        if (!pHm) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusHookWxIn*>(pBuf);
        const Status eS = pHm->Enforce_Wx(static_cast<Paddr>(pIn->u64GpaBase), pIn->u64Size);
        if (eS != Status::OK) eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- HOOK_ADD: add a page hook --------------------------------------------
    case ANIMUS_IOCTL_HOOK_ADD: {
        if (ulInLen < sizeof(AnimusHookAddIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pHm = Yggdrasil().Backend() ? Yggdrasil().Backend()->Hook_Manager() : nullptr;
        if (!pHm) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusHookAddIn*>(pBuf);
        const Status eS = pHm->Set_Page_Permissions(
            static_cast<Paddr>(pIn->u64GpaTarget),
            static_cast<hook::PagePerm>(pIn->u8Perms));
        if (eS != Status::OK) eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- HOOK_ADD_EX: add a kind-aware page hook (shadow content or CPL-gated) --
    case ANIMUS_IOCTL_HOOK_ADD_EX: {
        if (ulInLen < sizeof(AnimusHookAddExIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pHm = Yggdrasil().Backend() ? Yggdrasil().Backend()->Hook_Manager() : nullptr;
        if (!pHm) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusHookAddExIn*>(pBuf);
        const Paddr paTarget = static_cast<Paddr>(pIn->u64GpaTarget);
        Status eS;
        switch (pIn->u32Kind) {
        case ANIMUS_HOOK_KIND_EXEC:
            eS = pHm->Add_Shadow_Hook(paTarget, pIn->aContent, nullptr, nullptr,
                                      hook::HookKind::EXEC);
            break;
        case ANIMUS_HOOK_KIND_WRITE_SHADOW:
            eS = pHm->Add_Shadow_Hook(paTarget, pIn->aContent, nullptr, nullptr,
                                      hook::HookKind::WRITE_SHADOW);
            break;
        case ANIMUS_HOOK_KIND_READ_SHADOW:
            eS = pHm->Add_Shadow_Hook(paTarget, pIn->aContent, nullptr, nullptr,
                                      hook::HookKind::READ_SHADOW);
            break;
        case ANIMUS_HOOK_KIND_MBEC_KERNEL_EXEC:
            eS = pHm->Add_Mode_Exec_Hook(paTarget, hook::HookKind::MBEC_KERNEL_EXEC);
            break;
        case ANIMUS_HOOK_KIND_MBEC_USER_EXEC:
            eS = pHm->Add_Mode_Exec_Hook(paTarget, hook::HookKind::MBEC_USER_EXEC);
            break;
        default:
            eS = Status::FAILED;
            break;
        }
        if (eS == Status::NOT_SUPPORTED) eNt = STATUS_NOT_SUPPORTED;
        else if (eS != Status::OK) eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- HOOK_DEL: remove a page hook -----------------------------------------
    case ANIMUS_IOCTL_HOOK_DEL: {
        if (ulInLen < sizeof(AnimusHookDelIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pHm = Yggdrasil().Backend() ? Yggdrasil().Backend()->Hook_Manager() : nullptr;
        if (!pHm) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusHookDelIn*>(pBuf);
        const Status eS = pHm->Remove_Hook(static_cast<Paddr>(pIn->u64GpaTarget));
        if (eS != Status::OK) eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- HOOK_QUERY: query page permissions ------------------------------------
    case ANIMUS_IOCTL_HOOK_QUERY: {
        if (ulInLen < sizeof(AnimusHookQueryIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        if (ulOutLen < sizeof(AnimusHookQueryOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pHm = Yggdrasil().Backend() ? Yggdrasil().Backend()->Hook_Manager() : nullptr;
        if (!pHm) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusHookQueryIn*>(pBuf);
        auto* pOut = static_cast<AnimusHookQueryOut*>(pBuf);
        const Paddr pa = static_cast<Paddr>(pIn->u64GpaTarget);
        const hook::PagePerm eP = pHm->Query_Permissions(pa);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u8Perms = static_cast<u8>(eP);
        pOut->bHooked = (eP != hook::PERM_RWX) ? 1 : 0;
        ulWritten = sizeof(AnimusHookQueryOut);
        break;
    }

    // ---- SET_EXCEPTION_BITMAP: change exception intercept mask ----------------
    case ANIMUS_IOCTL_SET_EXCEPTION_BITMAP: {
        if (ulInLen < sizeof(AnimusExceptionBitmapIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pBe = Yggdrasil().Backend();
        if (!pBe) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusExceptionBitmapIn*>(pBuf);
        pBe->Set_Exception_Bitmap(pIn->u32Bitmap);
        ANIMUS_DEBUG("exception bitmap set to 0x%x", pIn->u32Bitmap);
        break;
    }

    // ---- SET_INTERCEPT: toggle an intercept at runtime -------------------------
    case ANIMUS_IOCTL_SET_INTERCEPT: {
        if (ulInLen < sizeof(AnimusSetInterceptIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pBe = Yggdrasil().Backend();
        if (!pBe) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusSetInterceptIn*>(pBuf);
        pBe->Set_Intercept(pIn->u32Intercept, pIn->u32Enable != 0);
        break;
    }

    // ---- PML_ENABLE: toggle dirty page logging ----------------------------------
    case ANIMUS_IOCTL_PML_ENABLE: {
        if (ulInLen < sizeof(AnimusPmlEnableIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pBe = Yggdrasil().Backend();
        if (!pBe) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusPmlEnableIn*>(pBuf);
        const Status eS = pIn->u32Enable ? pBe->Enable_Pml() : pBe->Disable_Pml();
        if (eS != Status::OK) eNt = STATUS_NOT_SUPPORTED;
        break;
    }

    // ---- PML_DRAIN: drain dirty GPA ring buffer --------------------------------
    case ANIMUS_IOCTL_PML_DRAIN: {
        if (ulOutLen < sizeof(AnimusPmlDrainOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pBe = Yggdrasil().Backend();
        if (!pBe) { eNt = STATUS_NOT_SUPPORTED; break; }
        auto* pOut = static_cast<AnimusPmlDrainOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u32Count = pBe->Drain_Dirty_Log(pOut->aGpas, ANIMUS_PML_DRAIN_MAX);
        pOut->u32Overflows = pBe->Dirty_Log_Overflows();
        ulWritten = sizeof(AnimusPmlDrainOut);
        break;
    }

    // ---- MSR_INTERCEPT: set/clear per-MSR interception --------------------------
    case ANIMUS_IOCTL_MSR_INTERCEPT: {
        if (ulInLen < sizeof(AnimusMsrInterceptIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pBe = Yggdrasil().Backend();
        if (!pBe) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusMsrInterceptIn*>(pBuf);
        const bool bRead  = !!(pIn->u32Flags & ANIMUS_MSR_READ);
        const bool bWrite = !!(pIn->u32Flags & ANIMUS_MSR_WRITE);
        const Status eMsrStatus = (pIn->u32Flags & ANIMUS_MSR_CLEAR)
            ? pBe->Clear_Msr_Intercept(pIn->u32Msr, bRead, bWrite)
            : pBe->Set_Msr_Intercept(pIn->u32Msr, bRead, bWrite);
        if (eMsrStatus == Status::OUT_OF_MEMORY) eNt = STATUS_INSUFFICIENT_RESOURCES;
        else if (eMsrStatus != Status::OK)       eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- CPUID_FILTER: add a CPUID result override -------------------------------
    case ANIMUS_IOCTL_CPUID_FILTER: {
        if (ulInLen < sizeof(AnimusCpuidFilterIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pBe = Yggdrasil().Backend();
        if (!pBe) { eNt = STATUS_NOT_SUPPORTED; break; }
        const auto* pIn = static_cast<const AnimusCpuidFilterIn*>(pBuf);
        IVirtualization::CpuidOverride ov = {};
        ov.u32Leaf    = pIn->u32Leaf;
        ov.u32Subleaf = pIn->u32Subleaf;
        ov.u32Eax     = pIn->u32Eax;
        ov.u32Ebx     = pIn->u32Ebx;
        ov.u32Ecx     = pIn->u32Ecx;
        ov.u32Edx     = pIn->u32Edx;
        ov.u32Mask    = pIn->u32Mask;
        ov.u64TargetPid = pIn->u64TargetPid;
        if (pBe->Add_Cpuid_Override(ov) != Status::OK)
            eNt = STATUS_INSUFFICIENT_RESOURCES;
        break;
    }

    // ---- READ_GUEST_VIRT: read guest virtual memory through guest CR3 ----------
    case ANIMUS_IOCTL_READ_GUEST_VIRT: {
        if (ulInLen < sizeof(AnimusReadGuestVirtIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        if (ulOutLen < sizeof(AnimusReadGuestVirtOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusReadGuestVirtIn*>(pBuf);
        if (oIn.u32Size == 0 || oIn.u32Size > 4096) { eNt = STATUS_INVALID_PARAMETER; break; }
        auto* pOut = static_cast<AnimusReadGuestVirtOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        const u64 u64Cr3 = oIn.u64Cr3 ? oIn.u64Cr3 : __readcr3();
        if (mem::Read_Guest_Virtual(u64Cr3, oIn.u64Va, pOut->aData, oIn.u32Size)) {
            pOut->u32BytesRead = oIn.u32Size;
        } else {
            pOut->u32BytesRead = 0;
            eNt = STATUS_ACCESS_VIOLATION;
        }
        ulWritten = sizeof(AnimusReadGuestVirtOut);
        break;
    }

    // ---- WRITE_GUEST_VIRT: write guest virtual memory through guest CR3 ---------
    case ANIMUS_IOCTL_WRITE_GUEST_VIRT: {
        if (ulInLen < sizeof(AnimusWriteGuestVirtIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusWriteGuestVirtIn*>(pBuf);
        if (oIn.u32Size == 0 || oIn.u32Size > 4096) { eNt = STATUS_INVALID_PARAMETER; break; }
        const u64 u64Cr3 = oIn.u64Cr3 ? oIn.u64Cr3 : __readcr3();
        if (!mem::Write_Guest_Virtual(u64Cr3, oIn.u64Va, oIn.aData, oIn.u32Size))
            eNt = STATUS_ACCESS_VIOLATION;
        break;
    }

    // ---- GET_TRAP_FRAME: build KTRAP_FRAME from last VM-exit guest state ------
    case ANIMUS_IOCTL_GET_TRAP_FRAME: {
        if (ulInLen < sizeof(AnimusGetTrapFrameIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusGetTrapFrameIn*>(pBuf);
        auto& rHv = Yggdrasil();
        if (oIn.u32VcpuIndex >= rHv.Lp_Count()) { eNt = STATUS_INVALID_PARAMETER; break; }
        if (ulOutLen < sizeof(debug::KtrapFrame)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        Vcpu* pVcpu = rHv.Get_Vcpu(oIn.u32VcpuIndex);
        if (!pVcpu) { eNt = STATUS_INVALID_PARAMETER; break; }
        const auto& rVcpu = *pVcpu;
        debug::GuestRegs regs = {};
        regs.u64Rax = rVcpu.u64LastRax; regs.u64Rbx = rVcpu.u64LastRbx;
        regs.u64Rcx = rVcpu.u64LastRcx; regs.u64Rdx = rVcpu.u64LastRdx;
        regs.u64Rsi = rVcpu.u64LastRsi; regs.u64Rdi = rVcpu.u64LastRdi;
        regs.u64Rbp = rVcpu.u64LastRbp; regs.u64Rsp = rVcpu.u64LastRsp;
        regs.u64R8  = rVcpu.u64LastR8;  regs.u64R9  = rVcpu.u64LastR9;
        regs.u64R10 = rVcpu.u64LastR10; regs.u64R11 = rVcpu.u64LastR11;
        regs.u64R12 = rVcpu.u64LastR12; regs.u64R13 = rVcpu.u64LastR13;
        regs.u64R14 = rVcpu.u64LastR14; regs.u64R15 = rVcpu.u64LastR15;
        regs.u64Rip = rVcpu.u64LastRip; regs.u64Rflags = rVcpu.u64LastRflags;
        regs.u16Cs = rVcpu.u16LastCs; regs.u16Ss = rVcpu.u16LastSs;
        regs.u16Ds = rVcpu.u16LastDs; regs.u16Es = rVcpu.u16LastEs;
        regs.u16Fs = rVcpu.u16LastFs; regs.u16Gs = rVcpu.u16LastGs;
        regs.u64Cr3 = rVcpu.u64LastCr3;
        regs.u64Dr0 = rVcpu.u64LastDr0; regs.u64Dr1 = rVcpu.u64LastDr1;
        regs.u64Dr2 = rVcpu.u64LastDr2; regs.u64Dr3 = rVcpu.u64LastDr3;
        regs.u64Dr6 = rVcpu.u64LastDr6; regs.u64Dr7 = rVcpu.u64LastDr7;
        regs.u64GsBase = rVcpu.u64LastGsBase;
        regs.u64DebugCtl = rVcpu.u64LastDebugCtl;
        auto* pFrame = static_cast<debug::KtrapFrame*>(pBuf);
        debug::Build_Trap_Frame(*pFrame, regs);
        ulWritten = sizeof(debug::KtrapFrame);
        break;
    }

    // ---- SET_HW_BP: install a hardware breakpoint on guest DR0-3 ---------------
    case ANIMUS_IOCTL_SET_HW_BP: {
        // Also accept the v1 input size. A v1 AnimusSetHwBpIn ended at
        // u64Address and had no condition string, so a DLL built against the
        // old layout still sends that many bytes; rejecting it with
        // BUFFER_TOO_SMALL would make a driver-only upgrade break every old
        // client. A zeroed tail means "unconditional", which is precisely v1
        // behaviour.
        // acCondition is the last member of the current layout, so its offset
        // is exactly the size of the v1 struct (which ended at u64Address).
        // FIELD_OFFSET rather than offsetof: it is the WDK macro and is
        // always available from ntddk.h, without relying on <stddef.h>
        // having been pulled in.
        const u32 u32V1Size =
            static_cast<u32>(FIELD_OFFSET(AnimusSetHwBpIn, acCondition));
        if (ulInLen < u32V1Size) { eNt = STATUS_BUFFER_TOO_SMALL; break; }

        AnimusSetHwBpIn oIn = {};
        RtlCopyMemory(&oIn, pBuf,
                      (ulInLen < sizeof(oIn)) ? ulInLen : sizeof(oIn));
        if (oIn.u32Slot > 3) { eNt = STATUS_INVALID_PARAMETER; break; }
        if (!Validate_Hw_Bp(oIn.u64Address, oIn.u32Condition, oIn.u32Length)) {
            eNt = STATUS_INVALID_PARAMETER; break;
        }
        // A caller-supplied condition that isn't NUL-terminated within the
        // buffer would run Evaluate() (and RtlStringCbCopyA below) off the
        // end of the condition array; force termination before it goes
        // anywhere. The input was zero-initialised above, so a short (v1)
        // input is already terminated.
        oIn.acCondition[ANIMUS_IOCTL_BP_COND_MAX - 1] = '\0';
        if (oIn.acCondition[0] != '\0') {
            // Validate eagerly against a dummy all-zero register snapshot:
            // a typo should fail the IOCTL now, not silently "fail open"
            // (let every #DB through) for however long until someone
            // notices the breakpoint never suppresses anything.
            script::ExprVar aDummy[script::ANIMUS_EXPR_REG_COUNT];
            script::Fill_Register_Vars(aDummy, 0, 0, 0, 0, 0, 0, 0, 0,
                                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            const auto oProbe = script::Evaluate(oIn.acCondition, aDummy,
                                                  script::ANIMUS_EXPR_REG_COUNT);
            if (!oProbe.bValid) { eNt = STATUS_INVALID_PARAMETER; break; }
        }
        auto& rHv = Yggdrasil();
        IVirtualization* pBackend = rHv.Backend();
        if (oIn.u32VcpuIndex == 0xFFFFFFFFu) {
            for (u32 i = 0; i < rHv.Lp_Count(); ++i) {
                Vcpu* pVcpu = rHv.Get_Vcpu(i);
                if (pVcpu)
                    Apply_Hw_Bp(*pVcpu, oIn.u32Slot, oIn.u64Address,
                               oIn.u32Condition, oIn.u32Length, true,
                               pBackend, oIn.acCondition);
            }
        } else {
            Vcpu* pVcpu = rHv.Get_Vcpu(oIn.u32VcpuIndex);
            if (!pVcpu) { eNt = STATUS_INVALID_PARAMETER; break; }
            Apply_Hw_Bp(*pVcpu, oIn.u32Slot, oIn.u64Address,
                       oIn.u32Condition, oIn.u32Length, true,
                       pBackend, oIn.acCondition);
        }
        break;
    }

    // ---- CLEAR_HW_BP: remove a hardware breakpoint from a DR slot --------------
    case ANIMUS_IOCTL_CLEAR_HW_BP: {
        if (ulInLen < sizeof(AnimusClearHwBpIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusClearHwBpIn*>(pBuf);
        if (oIn.u32Slot > 3) { eNt = STATUS_INVALID_PARAMETER; break; }
        auto& rHv = Yggdrasil();
        IVirtualization* pBackend = rHv.Backend();
        if (oIn.u32VcpuIndex == 0xFFFFFFFFu) {
            for (u32 i = 0; i < rHv.Lp_Count(); ++i) {
                Vcpu* pVcpu = rHv.Get_Vcpu(i);
                if (pVcpu)
                    Apply_Hw_Bp(*pVcpu, oIn.u32Slot, 0, 0, 0, false, pBackend);
            }
        } else {
            Vcpu* pVcpu = rHv.Get_Vcpu(oIn.u32VcpuIndex);
            if (!pVcpu) { eNt = STATUS_INVALID_PARAMETER; break; }
            Apply_Hw_Bp(*pVcpu, oIn.u32Slot, 0, 0, 0, false, pBackend);
        }
        break;
    }

    // ---- LIST_HW_BP: query a specific VCPU's 4 DR slots -----------------------
    case ANIMUS_IOCTL_LIST_HW_BP: {
        if (ulInLen < sizeof(AnimusListHwBpIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusListHwBpIn*>(pBuf);
        if (ulOutLen < sizeof(AnimusListHwBpOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        Vcpu* pVcpu = Yggdrasil().Get_Vcpu(oIn.u32VcpuIndex);
        if (!pVcpu) { eNt = STATUS_INVALID_PARAMETER; break; }
        AnimusListHwBpOut oOut = {};
        {
            KIRQL oOldIrql;
            KeAcquireSpinLock(&pVcpu->oHwBpLock, &oOldIrql);
            for (u32 i = 0; i < 4; ++i) {
                oOut.aSlots[i].u64Address      = pVcpu->aHwBp[i].u64Address;
                oOut.aSlots[i].u32Condition    = pVcpu->aHwBp[i].u32Condition;
                oOut.aSlots[i].u32Length       = pVcpu->aHwBp[i].u32Length;
                oOut.aSlots[i].u32Enabled      = pVcpu->aHwBp[i].bEnabled ? 1u : 0u;
                oOut.aSlots[i].u32HasCondition = pVcpu->aHwBp[i].bHasCondition ? 1u : 0u;
                RtlStringCbCopyA(oOut.aSlots[i].acCondition, sizeof(oOut.aSlots[i].acCondition),
                                 pVcpu->aHwBp[i].acCondition);
            }
            KeReleaseSpinLock(&pVcpu->oHwBpLock, oOldIrql);
        }
        *static_cast<AnimusListHwBpOut*>(pBuf) = oOut;
        ulWritten = sizeof(AnimusListHwBpOut);
        break;
    }

    // ---- DEBUG_BREAK: freeze all guest LPs via NMI --------------------------
    case ANIMUS_IOCTL_DEBUG_BREAK: {
        Status s = debug::Debug_Ctrl().Break_All();
        if (s != Status::OK) eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- DEBUG_CONTINUE: resume all halted LPs --------------------------------
    case ANIMUS_IOCTL_DEBUG_CONTINUE: {
        debug::Debug_Ctrl().Continue_All();
        break;
    }

    // ---- DEBUG_CONTINUE_ONE: resume exactly one halted LP ----------------------
    // Everything else stays halted - the GDB stub's `vCont;c:tid` needs
    // exactly this, which Continue_All() alone can't express.
    case ANIMUS_IOCTL_DEBUG_CONTINUE_ONE: {
        if (ulInLen < sizeof(AnimusDebugContinueOneIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto* pIn = static_cast<const AnimusDebugContinueOneIn*>(pBuf);
        if (pIn->u32VcpuIndex >= Yggdrasil().Lp_Count()) { eNt = STATUS_INVALID_PARAMETER; break; }
        debug::Debug_Ctrl().Continue_One(pIn->u32VcpuIndex);
        break;
    }

    // ---- DEBUG_CORE_STATUS: per-LP halted bitmap --------------------------------
    case ANIMUS_IOCTL_DEBUG_CORE_STATUS: {
        static_assert(ANIMUS_DEBUG_MAX_LP == debug::MAX_LP_COUNT,
                      "ANIMUS_DEBUG_MAX_LP must mirror debug::MAX_LP_COUNT");
        if (ulOutLen < sizeof(AnimusDebugCoreStatusOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusDebugCoreStatusOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        const u32 u32Lps = Yggdrasil().Lp_Count();
        pOut->u32LpCount = u32Lps;
        for (u32 i = 0; i < u32Lps && i < ANIMUS_DEBUG_MAX_LP; ++i) {
            const auto* pState = debug::Debug_Ctrl().Get_State(i);
            pOut->au32Halted[i] = (pState && pState->u32Halted) ? 1u : 0u;
        }
        ulWritten = sizeof(AnimusDebugCoreStatusOut);
        break;
    }

    // ---- DEBUG_STATUS: query break state ---------------------------------------
    case ANIMUS_IOCTL_DEBUG_STATUS: {
        if (ulOutLen < sizeof(AnimusDebugStatusOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusDebugStatusOut*>(pBuf);
        pOut->u32Broken = debug::Debug_Ctrl().Is_Broken() ? 1u : 0u;
        pOut->u32LpCount = Yggdrasil().Lp_Count();
        ulWritten = sizeof(AnimusDebugStatusOut);
        break;
    }

    // ---- BYTECODE_INSTALL: install a bytecode filter program -------------------
    case ANIMUS_IOCTL_BYTECODE_INSTALL: {
        static_assert(ANIMUS_BYTECODE_MAX_PROGRAM == script::ANIMUS_BYTECODE_MAX_SIZE,
                      "ANIMUS_BYTECODE_MAX_PROGRAM must mirror script::ANIMUS_BYTECODE_MAX_SIZE");
        if (ulInLen < sizeof(AnimusBytecodeInstallIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto* pIn = static_cast<const AnimusBytecodeInstallIn*>(pBuf);
        if (pIn->u32ProgramSize == 0 || pIn->u32ProgramSize > ANIMUS_BYTECODE_MAX_PROGRAM) {
            eNt = STATUS_INVALID_PARAMETER; break;
        }
        const int iSlot = script::Bytecode_Slots().Install(
            pIn->u32TriggerKind, pIn->u32TriggerParam,
            pIn->aProgram, pIn->u32ProgramSize);
        if (iSlot < 0) { eNt = STATUS_INSUFFICIENT_RESOURCES; break; }
        break;
    }

    // ---- SINGLE_STEP: run one guest instruction on an already-halted LP -------
    case ANIMUS_IOCTL_SINGLE_STEP: {
        if (ulInLen < sizeof(AnimusSingleStepIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusSingleStepIn*>(pBuf);
        auto& rHv = Yggdrasil();
        if (oIn.u32VcpuIndex >= rHv.Lp_Count()) { eNt = STATUS_INVALID_PARAMETER; break; }
        auto* pDbgState = debug::Debug_Ctrl().Get_State(oIn.u32VcpuIndex);
        if (!pDbgState || !pDbgState->u32Halted) { eNt = STATUS_INVALID_DEVICE_STATE; break; }
        const Status s = debug::Debug_Ctrl().Dispatch_Task(
            oIn.u32VcpuIndex, debug::HaltedTask::SINGLE_STEP, 0);
        if (s != Status::OK) eNt = STATUS_UNSUCCESSFUL;
        break;
    }

    // ---- WAIT_EVENT: block for the next Break_All()/single-step stop ---------
    case ANIMUS_IOCTL_WAIT_EVENT: {
        if (ulInLen < sizeof(AnimusWaitEventIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        if (ulOutLen < sizeof(AnimusWaitEventOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusWaitEventIn*>(pBuf);
        debug::StopInfo oStop = {};
        const Status s = debug::Debug_Ctrl().Wait_For_Stop(oStop, oIn.u32TimeoutMs);
        auto* pOut = static_cast<AnimusWaitEventOut*>(pBuf);
        *pOut = {};
        if (s == Status::TIMEOUT) {
            pOut->u32TimedOut = 1;
        } else {
            pOut->u32CoreId = oStop.u32CoreId;
            pOut->u32Reason = static_cast<u32>(oStop.eReason);
            pOut->u64Rip    = oStop.u64Rip;
            pOut->u64Cr3    = oStop.u64Cr3;
        }
        ulWritten = sizeof(AnimusWaitEventOut);
        break;
    }

    // ---- CR_WRITE_INTERCEPT: toggle MOV-to-CR0/CR4 exiting --------------------
    case ANIMUS_IOCTL_CR_WRITE_INTERCEPT: {
        if (ulInLen < sizeof(AnimusCrWriteInterceptIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusCrWriteInterceptIn*>(pBuf);
        if (oIn.u32CrNum != 0 && oIn.u32CrNum != 4) { eNt = STATUS_INVALID_PARAMETER; break; }
        auto* pBack = Yggdrasil().Backend();
        if (!pBack) { eNt = STATUS_DEVICE_NOT_READY; break; }
        if (oIn.u32Enable) pBack->Enable_Cr_Write_Exit(oIn.u32CrNum);
        else               pBack->Disable_Cr_Write_Exit(oIn.u32CrNum);
        break;
    }

    // ---- IO_PORT_INTERCEPT: toggle per-port I/O exiting -----------------------
    case ANIMUS_IOCTL_IO_PORT_INTERCEPT: {
        if (ulInLen < sizeof(AnimusIoPortInterceptIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusIoPortInterceptIn*>(pBuf);
        auto* pBack = Yggdrasil().Backend();
        if (!pBack) { eNt = STATUS_DEVICE_NOT_READY; break; }
        if (oIn.u32Enable) pBack->Set_Io_Port_Intercept(oIn.u16Port);
        else               pBack->Clear_Io_Port_Intercept(oIn.u16Port);
        break;
    }

    // ---- DESC_TABLE_INTERCEPT: toggle GDTR/IDTR/LDTR/TR access exiting --------
    case ANIMUS_IOCTL_DESC_TABLE_INTERCEPT: {
        if (ulInLen < sizeof(AnimusDescTableInterceptIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusDescTableInterceptIn*>(pBuf);
        if (oIn.u32Register > 3) { eNt = STATUS_INVALID_PARAMETER; break; }
        auto* pBack = Yggdrasil().Backend();
        if (!pBack) { eNt = STATUS_DEVICE_NOT_READY; break; }
        if (oIn.u32Enable) pBack->Enable_Desc_Table_Exit(oIn.u32Register);
        else               pBack->Disable_Desc_Table_Exit(oIn.u32Register);
        break;
    }

    // ---- WALK_CALLSTACK: heuristic scan of the guest stack for return addrs --
    case ANIMUS_IOCTL_WALK_CALLSTACK: {
        if (ulInLen < sizeof(AnimusWalkCallstackIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusWalkCallstackIn*>(pBuf);
        if (oIn.u32FrameCount == 0 || oIn.u32FrameCount > ANIMUS_CALLSTACK_MAX_FRAMES) {
            eNt = STATUS_INVALID_PARAMETER; break;
        }
        if (ulOutLen < sizeof(AnimusWalkCallstackOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const u64 u64Cr3 = oIn.u64Cr3 ? oIn.u64Cr3 : __readcr3();
        debug::CallstackFrame aFrames[debug::CALLSTACK_MAX_FRAMES] = {};
        const u32 u32Got = debug::Walk_Guest_Callstack(u64Cr3, oIn.u64StackVa,
                                                        oIn.u32FrameCount, aFrames);
        auto* pOut = static_cast<AnimusWalkCallstackOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u32FrameCount = u32Got;
        for (u32 i = 0; i < u32Got; ++i) {
            pOut->aFrames[i].u64StackAddr     = aFrames[i].u64StackAddr;
            pOut->aFrames[i].u64Value         = aFrames[i].u64Value;
            pOut->aFrames[i].u32StackAddrValid = aFrames[i].bStackAddrValid ? 1u : 0u;
            pOut->aFrames[i].u32LooksLikeCode  = aFrames[i].bLooksLikeCode ? 1u : 0u;
        }
        ulWritten = sizeof(AnimusWalkCallstackOut);
        break;
    }

    // ---- TIMING_JITTER_SET: configure TSC timing normalisation -----------------
    case ANIMUS_IOCTL_TIMING_JITTER_SET: {
        if (ulInLen < sizeof(AnimusTimingJitterIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusTimingJitterIn*>(pBuf);

        animus::spoof::TimingJitterConfig oCfg = {};
        oCfg.bEnabled                 = (oIn.u32Enabled != 0);
        oCfg.u64CpuidAverage          = oIn.u64CpuidAverage;
        oCfg.u64CpuidStandardDeviation = oIn.u64CpuidStandardDeviation;
        oCfg.u64TargetPid             = oIn.u64TargetPid;

        // Configure() only fails on the degenerate all-zero configuration;
        // surface that as an invalid parameter to the IOCTL caller.
        const Status eStatus = animus::spoof::Timing_Jitter().Configure(oCfg);
        if (eStatus != Status::OK) { eNt = STATUS_INVALID_PARAMETER; break; }

        ANIMUS_INFO("timing jitter %s (cpuid avg=%llu stddev=%llu pid=%llu)",
                    oCfg.bEnabled ? "enabled" : "disabled",
                    oCfg.u64CpuidAverage, oCfg.u64CpuidStandardDeviation,
                    oCfg.u64TargetPid);
        break;
    }

    // ---- SHAPESHIFT_SET: feed the previously-unwired spoofing config ----------
    case ANIMUS_IOCTL_SHAPESHIFT_SET: {
        if (ulInLen < sizeof(AnimusShapeshiftSetIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusShapeshiftSetIn*>(pBuf);

        if (oIn.u32TscMode > ANIMUS_TSC_SCALE) { eNt = STATUS_INVALID_PARAMETER; break; }
        if (oIn.u32TscMode == ANIMUS_TSC_SCALE && oIn.u64TscScaleMul == 0) {
            eNt = STATUS_INVALID_PARAMETER; break;
        }
        // VMX writes TSC_MULTIPLIER and both vendors write their TSC offset
        // / CR masks in Setup_Vcpu. Reconfiguring after START would leave
        // hardware and the software RDTSC path disagreeing, which is worse
        // than refusing the request.
        auto& rHv = Yggdrasil();
        auto* pBack = rHv.Backend();
        if (!pBack) { eNt = STATUS_DEVICE_NOT_READY; break; }
        if (rHv.Is_Running()) { eNt = STATUS_DEVICE_BUSY; break; }

        animus::spoof::ShapeshiftConfig oCfg = {};
        oCfg.bActive = (oIn.u32Flags & ANIMUS_SHAPE_ACTIVE) != 0;
        oCfg.oCpuid.bHideHypervisor = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_HV) != 0;
        oCfg.oCpuid.bSpoofVendor    = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_VENDOR) != 0;
        oCfg.oCpuid.bHideVmxSvm     = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_VMXSVM) != 0;
        oCfg.oCpuid.bClampMaxLeaf   = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_CLAMP) != 0;
        oCfg.oCpuid.bHideDebugFeatures = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_DEBUG) != 0;
        oCfg.oCpuid.bHidePerfMon    = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_PERFMON) != 0;
        oCfg.oCpuid.bZeroHvLeafRange = (oIn.u32Flags & ANIMUS_SHAPE_CPUID_ZERO_HV_RANGE) != 0;
        oCfg.oCpuid.u32MaxBasicLeaf = oIn.u32MaxBasicLeaf;
        oCfg.oCpuid.u32MaxExtLeaf   = oIn.u32MaxExtLeaf;

        oCfg.oCr.bEnabled       = (oIn.u32Flags & ANIMUS_SHAPE_CR_SHADOW) != 0;
        oCfg.oCr.u64Cr0Shadow   = oIn.au64Cr[0];
        oCfg.oCr.u64Cr0HostMask = oIn.au64Cr[1];
        oCfg.oCr.u64Cr4Shadow   = oIn.au64Cr[2];
        oCfg.oCr.u64Cr4HostMask = oIn.au64Cr[3];

        oCfg.oDr.bEnabled = (oIn.u32Flags & ANIMUS_SHAPE_DR_SHADOW) != 0;
        for (u32 i = 0; i < 4; ++i)
            oCfg.oDr.au64Dr[i] = oIn.au64Dr[i];
        oCfg.oDr.u64Dr6 = oIn.au64Dr[4];
        oCfg.oDr.u64Dr7 = oIn.au64Dr[5];

        oCfg.eTscMode       = static_cast<animus::spoof::TscMode>(oIn.u32TscMode);
        oCfg.i64TscOffset   = oIn.i64TscOffset;
        oCfg.u64TscScaleMul = oIn.u64TscScaleMul;

        pBack->Apply_Shapeshift_Config(oCfg);
        ANIMUS_INFO("shapeshift: active=%u tscMode=%u scaleMul=0x%llx cr=%u dr=%u",
                    oCfg.bActive ? 1u : 0u, oIn.u32TscMode,
                    static_cast<unsigned long long>(oCfg.u64TscScaleMul),
                    oCfg.oCr.bEnabled ? 1u : 0u, oCfg.oDr.bEnabled ? 1u : 0u);
        break;
    }

    // ---- SYSCALL_HOOK_ENABLE/DISABLE: toggle the EFER.SCE syscall hook --------
    case ANIMUS_IOCTL_SYSCALL_HOOK_ENABLE: {
        auto* pBack = Yggdrasil().Backend();
        if (!pBack) { eNt = STATUS_DEVICE_NOT_READY; break; }
        if (pBack->Enable_Syscall_Hook() != Status::OK) eNt = STATUS_NOT_SUPPORTED;
        break;
    }

    case ANIMUS_IOCTL_SYSCALL_HOOK_DISABLE: {
        auto* pBack = Yggdrasil().Backend();
        if (!pBack) { eNt = STATUS_DEVICE_NOT_READY; break; }
        if (pBack->Disable_Syscall_Hook() != Status::OK) eNt = STATUS_NOT_SUPPORTED;
        break;
    }

    // ---- SYSCALL_LOG_DRAIN: drain the syscall trace ring ----------------------
    case ANIMUS_IOCTL_SYSCALL_LOG_DRAIN: {
        if (ulOutLen < sizeof(AnimusSyscallLogDrainOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        // Pool, not stack: 256 entries is 8KB, too much for a kernel stack
        // frame inside this dispatch switch (same pattern as EXIT_TRACE_DRAIN).
        auto* aEntries = static_cast<emulate::SyscallLogEntry*>(mem::Pool_Alloc(
            sizeof(emulate::SyscallLogEntry) * ANIMUS_SYSCALL_LOG_DRAIN_MAX));
        if (!aEntries) { eNt = STATUS_INSUFFICIENT_RESOURCES; break; }
        const u32 u32Got = emulate::Syscall_Log().Drain(aEntries, ANIMUS_SYSCALL_LOG_DRAIN_MAX);
        auto* pOut = static_cast<AnimusSyscallLogDrainOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u32Count = u32Got;
        pOut->u32Overflows = emulate::Syscall_Log().Overflow_Count();
        for (u32 i = 0; i < u32Got; ++i) {
            pOut->aEntries[i].u64SyscallNum = aEntries[i].u64SyscallNum;
            pOut->aEntries[i].u64CallerRip  = aEntries[i].u64CallerRip;
            pOut->aEntries[i].u64Pid        = aEntries[i].u64Pid;
            pOut->aEntries[i].u32CoreId     = aEntries[i].u32CoreId;
        }
        mem::Pool_Free(aEntries);
        ulWritten = sizeof(AnimusSyscallLogDrainOut);
        break;
    }

    // ---- PROCESS_TRACK/UNTRACK: the process finder ----------------------------
    case ANIMUS_IOCTL_PROCESS_TRACK: {
        if (ulInLen < sizeof(AnimusProcessTrackIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusProcessTrackIn*>(pBuf);
        if (process::Process_Track().Track(oIn.u64Pid) != Status::OK)
            eNt = STATUS_INSUFFICIENT_RESOURCES;
        break;
    }

    case ANIMUS_IOCTL_PROCESS_UNTRACK: {
        if (ulInLen < sizeof(AnimusProcessTrackIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusProcessTrackIn*>(pBuf);
        if (process::Process_Track().Untrack(oIn.u64Pid) != Status::OK)
            eNt = STATUS_INVALID_PARAMETER;
        break;
    }

    // ---- PROCESS_EVENTS_DRAIN: create/exit/image-load events, for the TUI's --
    // auto-escalate feature. No staging buffer needed unlike exit-trace drain -
    // AnimusProcessEventOut is ProcessNotify's own ring entry type too, so
    // Drain() writes straight into the IOCTL output buffer.
    case ANIMUS_IOCTL_PROCESS_EVENTS_DRAIN: {
        if (ulOutLen < sizeof(AnimusProcessEventDrainOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto* pOut = static_cast<AnimusProcessEventDrainOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u32Count = Process_Notify().Drain(pOut->aEntries,
                                               ANIMUS_PROCESS_EVENT_MAX);
        ulWritten = sizeof(AnimusProcessEventDrainOut);
        break;
    }

    case ANIMUS_IOCTL_PROCESS_LIST: {
        if (ulOutLen < sizeof(AnimusProcessListOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusProcessListOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));

        animus::process::TrackedProcess aEntries[ANIMUS_PROCESS_LIST_MAX] = {};
        const u32 u32Count = process::Process_Track().List(aEntries,
                                                            ANIMUS_PROCESS_LIST_MAX);
        pOut->u32Count = u32Count;
        for (u32 i = 0; i < u32Count; ++i) {
            pOut->aEntries[i].u64Pid     = aEntries[i].u64Pid;
            pOut->aEntries[i].u64Cr3     = aEntries[i].u64Cr3;
            pOut->aEntries[i].u32Resolved = aEntries[i].bResolved ? 1u : 0u;
        }
        ulWritten = sizeof(AnimusProcessListOut);
        break;
    }

    // ---- AFTER_SCRUB_SET: configure return-path syscall output scrubbing ----
    case ANIMUS_IOCTL_AFTER_SCRUB_SET: {
        if (ulInLen < sizeof(AnimusAfterScrubSetIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusAfterScrubSetIn*>(pBuf);

        animus::emulate::AfterScrubConfig oCfg;
        oCfg.bEnabled                 = (oIn.u32Enabled != 0);
        oCfg.u32ClassMask             = oIn.u32ClassMask;
        oCfg.u64TargetPid            = oIn.u64TargetPid;
        oCfg.u32ScrubbedSyscallCount = oIn.u32ScrubbedSyscallCount;
        for (u32 i = 0; i < ANIMUS_AFTER_SCRUB_MAX_SYCALLS && i < oIn.u32ScrubbedSyscallCount; ++i) {
            oCfg.au32ScrubbedSyscalls[i] = oIn.au32ScrubbedSyscalls[i];
        }

        const Status eStatus = emulate::After_Scrub().Set_Config(oCfg);
        if (eStatus != Status::OK) { eNt = STATUS_INVALID_PARAMETER; break; }

        ANIMUS_INFO("after-scrub %s (classmask=0x%x targetpid=%llu syscalls=%u)",
                    oCfg.bEnabled ? "enabled" : "disabled",
                    oCfg.u32ClassMask, oCfg.u64TargetPid, oCfg.u32ScrubbedSyscallCount);
        break;
    }

    // ---- AFTER_SCRUB_STATS: query after-scrub counters ------------------------
    case ANIMUS_IOCTL_AFTER_SCRUB_STATS: {
        if (ulOutLen < sizeof(AnimusAfterScrubStatsOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusAfterScrubStatsOut*>(pBuf);
        const emulate::AfterScrubConfig& rCfg = emulate::After_Scrub().Get_Config();
        pOut->u32Enabled            = rCfg.bEnabled ? 1u : 0u;
        pOut->u32ScrubbedSyscallCount = rCfg.u32ScrubbedSyscallCount;
        pOut->u64Armed              = emulate::After_Scrub().Scrub_Arms();
        pOut->u64Applied            = emulate::After_Scrub().Scrub_Applied();
        pOut->u64Dropped            = emulate::After_Scrub().Scrub_Dropped();
        pOut->u64Failures           = emulate::After_Scrub().Scrub_Failures();
        ulWritten = sizeof(AnimusAfterScrubStatsOut);
        break;
    }

    // ---- EVADE_SET: configure the optional bypass layer -------------------------
    case ANIMUS_IOCTL_EVADE_SET: {
        if (ulInLen < sizeof(AnimusEvadeSetIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusEvadeSetIn*>(pBuf);

        animus::evade::EvadeConfig oCfg;
        oCfg.bEnabled          = (oIn.u32Enabled != 0);
        oCfg.u64ActivationLeaf = oIn.u64ActivationLeaf;
        oCfg.u64BypassMagic    = oIn.u64BypassMagic;
        oCfg.u64TargetPid     = oIn.u64TargetPid;
        // A zero fake mask means "module default fake identity"; non-zero
        // selects the caller-registered override fields below.
        oCfg.u32FakeMask      = oIn.u32FakeMask  != 0 ? oIn.u32FakeMask  : oCfg.u32FakeMask;
        oCfg.u32FakeLeaf       = oIn.u32FakeMask  != 0 ? oIn.u32FakeLeaf  : oCfg.u32FakeLeaf;
        oCfg.u32FakeSubleaf   = oIn.u32FakeMask  != 0 ? oIn.u32FakeSubleaf : oCfg.u32FakeSubleaf;
        oCfg.u32FakeEax        = oIn.u32FakeMask  != 0 ? oIn.u32FakeEax    : oCfg.u32FakeEax;
        oCfg.u32FakeEbx        = oIn.u32FakeMask  != 0 ? oIn.u32FakeEbx    : oCfg.u32FakeEbx;
        oCfg.u32FakeEcx        = oIn.u32FakeMask  != 0 ? oIn.u32FakeEcx    : oCfg.u32FakeEcx;
        oCfg.u32FakeEdx        = oIn.u32FakeMask  != 0 ? oIn.u32FakeEdx    : oCfg.u32FakeEdx;

        const Status eStatus = animus::evade::Get_Evade().Set_Config(oCfg);
        if (eStatus != Status::OK) { eNt = STATUS_INVALID_PARAMETER; break; }

        ANIMUS_INFO("evade %s (activation=0x%llx magic=0x%llx targetpid=%llu)",
                    oCfg.bEnabled ? "enabled" : "disabled",
                    oCfg.u64ActivationLeaf, oCfg.u64BypassMagic, oCfg.u64TargetPid);
        break;
    }

    // ---- EVADE_STATS: query optional bypass counters ---------------------------
    case ANIMUS_IOCTL_EVADE_STATS: {
        if (ulOutLen < sizeof(AnimusEvadeStatsOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusEvadeStatsOut*>(pBuf);
        const animus::evade::EvadeConfig& rCfg = animus::evade::Get_Evade().Get_Config();
        pOut->u32Enabled  = rCfg.bEnabled ? 1u : 0u;
        pOut->u64Arms     = animus::evade::Get_Evade().Evade_Arms();
        pOut->u64Hijacks  = animus::evade::Get_Evade().Evade_Hijacks();
        pOut->u64Rejected = animus::evade::Get_Evade().Evade_Rejected();
        ulWritten = sizeof(AnimusEvadeStatsOut);
        break;
    }

    // ---- SMBIOSWMI_SET: configure the optional identity layer ------------------
    case ANIMUS_IOCTL_SMBIOSWMI_SET: {
        static_assert(ANIMUS_IOCTL_SMBIOS_STRINGS ==
                          animus::spoof::ANIMUS_SMBIOS_MAX_STRINGS,
                      "IOCTL/module SMBIOS string-count mismatch");
        static_assert(ANIMUS_IOCTL_SMBIOS_STR_CHARS ==
                          animus::spoof::ANIMUS_SMBIOS_MAX_STR_CHARS,
                      "IOCTL/module SMBIOS string-length mismatch");
        if (ulInLen < sizeof(AnimusSmbiosWmiSetIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusSmbiosWmiSetIn*>(pBuf);

        animus::spoof::SmbiosWmiConfig oCfg;
        oCfg.bEnabled          = (oIn.u32Enabled != 0);
        oCfg.u32FieldMask      = oIn.u32FieldMask;
        oCfg.u32StrCount       = oIn.u32StrCount > static_cast<u32>(ANIMUS_IOCTL_SMBIOS_STRINGS)
                                     ? static_cast<u32>(ANIMUS_IOCTL_SMBIOS_STRINGS)
                                     : oIn.u32StrCount;
        oCfg.u64ActivationLeaf = oIn.u64ActivationLeaf;
        oCfg.u64TargetPid      = oIn.u64TargetPid;
        RtlCopyMemory(oCfg.aacStrings, oIn.aacStrings, sizeof(oCfg.aacStrings));

        const Status eStatus = animus::spoof::Get_SmbiosWmi().Set_Config(oCfg);
        if (eStatus != Status::OK) { eNt = STATUS_INVALID_PARAMETER; break; }

        ANIMUS_INFO("smbioswmi %s (fields=0x%x strings=%u leaf=0x%llx targetpid=%llu)",
                    oCfg.bEnabled ? "enabled" : "disabled", oCfg.u32FieldMask,
                    oCfg.u32StrCount, oCfg.u64ActivationLeaf, oCfg.u64TargetPid);
        break;
    }

    // ---- SMBIOSWMI_STATS: query the optional identity layer --------------------
    case ANIMUS_IOCTL_SMBIOSWMI_STATS: {
        if (ulOutLen < sizeof(AnimusSmbiosWmiStatsOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusSmbiosWmiStatsOut*>(pBuf);
        const animus::spoof::SmbiosWmiConfig& rCfg =
            animus::spoof::Get_SmbiosWmi().Get_Config();
        pOut->u32Enabled  = rCfg.bEnabled ? 1u : 0u;
        pOut->u32ArmedNow = animus::spoof::Get_SmbiosWmi().Is_Armed() ? 1u : 0u;
        pOut->u64Arms     = animus::spoof::Get_SmbiosWmi().SmbiosWmi_Arms();
        pOut->u64Rejected = animus::spoof::Get_SmbiosWmi().SmbiosWmi_Rejected();
        ulWritten = sizeof(AnimusSmbiosWmiStatsOut);
        break;
    }

    // ---- SERIAL_SET: configure the optional polled UART transport --------------
    case ANIMUS_IOCTL_SERIAL_SET: {
        if (ulInLen < sizeof(AnimusSerialSetIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusSerialSetIn*>(pBuf);

        animus::serial::SerialConfig oCfg;
        oCfg.bEnabled     = (oIn.u32Enabled != 0);
        oCfg.bMirrorCodex = (oIn.u32MirrorCodex != 0);
        oCfg.u16PortBase  = static_cast<u16>(oIn.u32PortBase & 0xFFFF);
        oCfg.u32Divisor   = oIn.u32Divisor;

        const Status eStatus = animus::serial::Serial_Log().Set_Config(oCfg);
        if (eStatus != Status::OK) { eNt = STATUS_INVALID_PARAMETER; break; }

        ANIMUS_INFO("serial %s (port=0x%x divisor=%u mirror=%s)",
                    oCfg.bEnabled ? "enabled" : "disabled",
                    oCfg.u16PortBase, oCfg.u32Divisor,
                    oCfg.bMirrorCodex ? "on" : "off");
        break;
    }

    // ---- SERIAL_STATS: query transport counters --------------------------------
    case ANIMUS_IOCTL_SERIAL_STATS: {
        if (ulOutLen < sizeof(AnimusSerialStatsOut)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        auto* pOut = static_cast<AnimusSerialStatsOut*>(pBuf);
        const animus::serial::SerialConfig& rCfg =
            animus::serial::Serial_Log().Get_Config();
        pOut->u32Enabled  = rCfg.bEnabled ? 1u : 0u;
        pOut->u32PortBase = rCfg.u16PortBase;
        pOut->u64Writes   = animus::serial::Serial_Log().Serial_Writes();
        pOut->u64Drops    = animus::serial::Serial_Log().Serial_Drops();
        ulWritten = sizeof(AnimusSerialStatsOut);
        break;
    }

    // ---- SERIAL_WRITE: one caller-supplied line out the UART -------------------
    case ANIMUS_IOCTL_SERIAL_WRITE: {
        if (ulInLen < sizeof(AnimusSerialWriteIn)) { eNt = STATUS_BUFFER_TOO_SMALL; break; }
        const auto oIn = *static_cast<const AnimusSerialWriteIn*>(pBuf);
        const u32 u32Max = static_cast<u32>(ANIMUS_IOCTL_SERIAL_WRITE_MAX) - 1u;
        u32 u32Len = oIn.u32Len;
        if (u32Len > u32Max)
            u32Len = u32Max;
        // Guarantee a terminator without trusting the caller's tail byte.
        char szText[ANIMUS_IOCTL_SERIAL_WRITE_MAX];
        RtlCopyMemory(szText, oIn.szText, u32Len);
        szText[u32Len] = 0;
        animus::serial::Serial_Log().Write(szText, u32Len);
        ulWritten = 0;
        break;
    }

    // ---- EXPR_EVAL: evaluate one bounded integer expression --------------------
    case ANIMUS_IOCTL_EXPR_EVAL: {
        // The IOCTL wire cap (ANIMUS_IOCTL_EXPR_MAX_VARS == 8) is intentionally
        // smaller than the internal VM cap (ANIMUS_EXPR_MAX_VARS == 18) - see
        // the comment in core/script/expr.hpp. All we need here is that the
        // IOCTL's incoming vars fit inside the internal buffer.
        static_assert(ANIMUS_IOCTL_EXPR_MAX_VARS <= animus::script::ANIMUS_EXPR_MAX_VARS,
                      "IOCTL expression variable cap exceeds the VM's cap");
        static_assert(ANIMUS_IOCTL_EXPR_MAX_NAME == animus::script::ANIMUS_EXPR_MAX_NAME,
                      "IOCTL/module expression name-length mismatch");
        if (ulInLen < sizeof(AnimusExprEvalIn) ||
            ulOutLen < sizeof(AnimusExprEvalOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto oIn = *static_cast<const AnimusExprEvalIn*>(pBuf);
        oIn.szExpr[ANIMUS_IOCTL_EXPR_MAX - 1] = 0;

        animus::script::ExprVar aVars[animus::script::ANIMUS_EXPR_MAX_VARS] = {};
        u32 u32Count = oIn.u32VarCount;
        if (u32Count > animus::script::ANIMUS_EXPR_MAX_VARS)
            u32Count = animus::script::ANIMUS_EXPR_MAX_VARS;
        for (u32 i = 0; i < u32Count; ++i) {
            RtlCopyMemory(aVars[i].aName, oIn.aVars[i].aName,
                          sizeof(aVars[i].aName));
            aVars[i].aName[ANIMUS_IOCTL_EXPR_MAX_NAME - 1] = 0;
            aVars[i].u64Value = oIn.aVars[i].u64Value;
        }

        const animus::script::ExprResult oRes =
            animus::script::Evaluate(oIn.szExpr, aVars, u32Count);
        auto* pOut = static_cast<AnimusExprEvalOut*>(pBuf);
        pOut->u32Valid    = oRes.bValid ? 1u : 0u;
        pOut->u32ErrorPos = oRes.u32ErrorPos;
        pOut->u64Value    = oRes.u64Value;
        ulWritten = sizeof(AnimusExprEvalOut);
        break;
    }

    // ---- INSN_DECODE: conservative x86-64 length/mnemonic decode ---------------
    case ANIMUS_IOCTL_INSN_DECODE: {
        static_assert(ANIMUS_IOCTL_INSN_MAX_BYTES ==
                          animus::disasm::ANIMUS_INSN_MAX_BYTES,
                      "IOCTL/module instruction-length bound mismatch");
        static_assert(ANIMUS_IOCTL_INSN_MNEMONIC ==
                          animus::disasm::ANIMUS_INSN_MNEMONIC,
                      "IOCTL/module mnemonic-length mismatch");
        if (ulInLen < sizeof(AnimusInsnDecodeIn) ||
            ulOutLen < sizeof(AnimusInsnDecodeOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto oIn = *static_cast<const AnimusInsnDecodeIn*>(pBuf);
        u32 u32Len = oIn.u32Length;
        if (u32Len > animus::disasm::ANIMUS_INSN_MAX_BYTES)
            u32Len = animus::disasm::ANIMUS_INSN_MAX_BYTES;

        const animus::disasm::InsnInfo oInfo =
            animus::disasm::Decode(oIn.au8Bytes, u32Len);

        auto* pOut = static_cast<AnimusInsnDecodeOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u32Valid         = oInfo.bValid ? 1u : 0u;
        pOut->u32MnemonicKnown = oInfo.bMnemonicKnown ? 1u : 0u;
        pOut->u32HasModRm      = oInfo.bHasModRm ? 1u : 0u;
        pOut->u32Relative      = oInfo.bRelative ? 1u : 0u;
        pOut->u32LockPrefix    = oInfo.bLock ? 1u : 0u;
        pOut->u32Rep           = oInfo.bRep ? 1u : 0u;
        pOut->u32Repne         = oInfo.bRepne ? 1u : 0u;
        pOut->u32RexW          = oInfo.bRexW ? 1u : 0u;
        pOut->u32Operand16     = oInfo.bOperand16 ? 1u : 0u;
        pOut->u32Address32     = oInfo.bAddress32 ? 1u : 0u;
        pOut->u32Length        = oInfo.u8Length;
        pOut->u32OpcodeMap     = oInfo.u8OpcodeMap;
        pOut->u32Opcode        = oInfo.u8Opcode;
        pOut->u32ModRm         = oInfo.u8ModRm;
        pOut->u32Rex           = oInfo.u8Rex;
        pOut->u64Rel           = oInfo.u64Rel;
        RtlCopyMemory(pOut->aMnemonic, oInfo.aMnemonic,
                      sizeof(pOut->aMnemonic));
        ulWritten = sizeof(AnimusInsnDecodeOut);
        break;
    }

    // ---- IDT_GUARD_SET: configure the optional IDT guard ----------------------
    case ANIMUS_IOCTL_IDT_GUARD_SET: {
        static_assert(ANIMUS_IOCTL_IDT_MAX_ENTRIES ==
                          animus::idt::ANIMUS_IDT_MAX_VECTORS,
                      "IOCTL/module IDT vector-count mismatch");
        static_assert(ANIMUS_IOCTL_IDT_MAX_PAGES ==
                          animus::idt::ANIMUS_IDT_MAX_PAGES,
                      "IOCTL/module IDT page-count mismatch");
        if (ulInLen < sizeof(AnimusIdtGuardSetIn)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto oIn = *static_cast<const AnimusIdtGuardSetIn*>(pBuf);

        animus::idt::IdtGuardConfig oCfg;
        oCfg.bEnabled       = (oIn.u32Enabled != 0);
        oCfg.u32ProtectPages = oIn.u32ProtectPages;
        oCfg.u32Repair       = oIn.u32Repair;
        oCfg.u32LidtPolicy   = oIn.u32LidtPolicy;
        oCfg.u64TargetPid    = oIn.u64TargetPid;

        auto* pBackend = Yggdrasil().Backend();
        auto* pHooks = pBackend ? pBackend->Hook_Manager() : nullptr;
        const Status eStatus = animus::idt::Idt_Guard().Configure(
            oCfg, pBackend, pHooks);
        if (eStatus != Status::OK) {
            eNt = (eStatus == Status::NOT_SUPPORTED)
                      ? STATUS_NOT_SUPPORTED
                      : STATUS_INVALID_PARAMETER;
            break;
        }

        ANIMUS_INFO("idt guard %s (pages=%u repair=%u lidt=%u targetpid=%llu)",
                    oCfg.bEnabled ? "enabled" : "disabled",
                    oCfg.u32ProtectPages, oCfg.u32Repair, oCfg.u32LidtPolicy,
                    static_cast<unsigned long long>(oCfg.u64TargetPid));
        break;
    }

    // ---- IDT_QUERY: stored snapshot + guard counters ---------------------------
    case ANIMUS_IOCTL_IDT_QUERY: {
        if (ulOutLen < sizeof(AnimusIdtQueryOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto* pOut = static_cast<AnimusIdtQueryOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));

        const animus::idt::IdtGuardConfig& rCfg =
            animus::idt::Idt_Guard().Get_Config();
        animus::idt::IdtState oState = {};
        (void)animus::idt::Idt_Guard().Query(oState);

        pOut->u32Enabled      = rCfg.bEnabled ? 1u : 0u;
        pOut->u32ProtectPages = rCfg.u32ProtectPages;
        pOut->u32Repair       = rCfg.u32Repair;
        pOut->u32LidtPolicy   = rCfg.u32LidtPolicy;
        pOut->u32Valid        = oState.u32Valid;
        pOut->u32Count        = oState.u16Count;
        pOut->u32LidtGate     = animus::idt::Idt_Guard().Has_Lidt_Gate() ? 1u : 0u;
        pOut->u64Base         = oState.u64Base;
        pOut->u64TargetPid    = rCfg.u64TargetPid;
        pOut->u16Limit        = oState.u16Limit;
        pOut->u64Violations   = animus::idt::Idt_Guard().Idt_Violations();
        pOut->u64Repairs      = animus::idt::Idt_Guard().Idt_Repairs();
        pOut->u64LidtAllowed  = animus::idt::Idt_Guard().Idt_Lidt_Allowed();
        pOut->u64LidtLogged   = animus::idt::Idt_Guard().Idt_Lidt_Logged();
        pOut->u64LidtDenied   = animus::idt::Idt_Guard().Idt_Lidt_Denied();
        pOut->u64Recaptures   = animus::idt::Idt_Guard().Idt_Recaptures();

        u32 u32Count = oState.u16Count;
        if (u32Count > ANIMUS_IOCTL_IDT_MAX_ENTRIES)
            u32Count = ANIMUS_IOCTL_IDT_MAX_ENTRIES;
        for (u32 i = 0; i < u32Count; ++i) {
            animus::idt::IdtEntry oEntry = {};
            animus::idt::IdtGuard::Decode_Gate(oState.aRaw[i], oEntry);
            pOut->aEntries[i].u64Offset    = oEntry.u64Offset;
            pOut->aEntries[i].u64RawLow    = oEntry.u64RawLow;
            pOut->aEntries[i].u64RawHigh   = oEntry.u64RawHigh;
            pOut->aEntries[i].u16Selector  = oEntry.u16Selector;
            pOut->aEntries[i].u8Ist        = oEntry.u8Ist;
            pOut->aEntries[i].u8Type       = oEntry.u8Type;
            pOut->aEntries[i].u8Dpl        = oEntry.u8Dpl;
            pOut->aEntries[i].u8Present    = oEntry.u8Present;
        }
        ulWritten = sizeof(AnimusIdtQueryOut);
        break;
    }

    // ---- IDT_VERIFY: compare live IDT against the snapshot --------------------
    case ANIMUS_IOCTL_IDT_VERIFY: {
        if (ulInLen < sizeof(AnimusIdtVerifyIn) ||
            ulOutLen < sizeof(AnimusIdtVerifyOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto oIn = *static_cast<const AnimusIdtVerifyIn*>(pBuf);

        animus::idt::IdtVerifyResult oRes = {};
        const Status eStatus = animus::idt::Idt_Guard().Verify(
            oRes, oIn.u32Restore != 0);

        auto* pOut = static_cast<AnimusIdtVerifyOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        pOut->u32Valid         = oRes.u32Valid;
        pOut->u32BaseChanged   = oRes.u32BaseChanged;
        pOut->u32Changed       = oRes.u32Changed;
        pOut->u32Restored      = oRes.u32Restored;
        pOut->u32Compared      = oRes.u32Compared;
        pOut->u32FirstVector   = oRes.u32FirstVector;
        pOut->u64SnapshotBase  = oRes.u64SnapshotBase;
        pOut->u64CurrentBase   = oRes.u64CurrentBase;
        pOut->u16SnapshotLimit = oRes.u16SnapshotLimit;
        pOut->u16CurrentLimit  = oRes.u16CurrentLimit;
        pOut->u16SnapshotCount = oRes.u16SnapshotCount;
        pOut->u16CurrentCount  = oRes.u16CurrentCount;
        ulWritten = sizeof(AnimusIdtVerifyOut);

        if (eStatus != Status::OK)
            eNt = STATUS_INVALID_PARAMETER;
        break;
    }

    // ---- SELFTEST: driver-side smoke checks on this LP -------------------------
    case ANIMUS_IOCTL_SELFTEST: {
        if (ulInLen < sizeof(AnimusSelfTestIn) ||
            ulOutLen < sizeof(AnimusSelfTestOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto oIn = *static_cast<const AnimusSelfTestIn*>(pBuf);
        auto* pOut = static_cast<AnimusSelfTestOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));

        u32 u32Mask = oIn.u32Mask;
        if (u32Mask == 0) u32Mask = ANIMUS_SELFTEST_ALL;

        auto oRecord = [&](bool bOk, const char* pszName) {
            if (bOk) {
                ++pOut->u32Passed;
            } else {
                ++pOut->u32Failed;
                if (pOut->aFirstFailure[0] == 0)
                    RtlStringCchCopyA(pOut->aFirstFailure,
                                      sizeof(pOut->aFirstFailure), pszName);
            }
        };

        if ((u32Mask & ANIMUS_SELFTEST_DECODER) != 0) {
            const u8 a48Mov[]  = { 0x48, 0x89, 0xe5 };
            const animus::disasm::InsnInfo oMov =
                animus::disasm::Decode(a48Mov, sizeof(a48Mov));
            oRecord(oMov.bValid && oMov.u8Length == 3 &&
                    oMov.u8OpcodeMap == 0 && oMov.u8Opcode == 0x89,
                    "decoder.mov");

            const u8 aPause[] = { 0xF3, 0x90 };
            const animus::disasm::InsnInfo oPause =
                animus::disasm::Decode(aPause, sizeof(aPause));
            oRecord(oPause.bValid && oPause.u8Length == 2, "decoder.pause");

            const u8 aJmp[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };
            const animus::disasm::InsnInfo oJmp =
                animus::disasm::Decode(aJmp, sizeof(aJmp));
            oRecord(oJmp.bValid && oJmp.u8Length == 5 && oJmp.bRelative &&
                    oJmp.u64Rel == 0, "decoder.jmp_rel");

            const u8 aVex[] = { 0xC5, 0x08, 0x7E };
            const animus::disasm::InsnInfo oVex =
                animus::disasm::Decode(aVex, sizeof(aVex));
            oRecord(!oVex.bValid, "decoder.vex_rejected");
        }

        if ((u32Mask & ANIMUS_SELFTEST_EXPR) != 0) {
            const animus::script::ExprResult r1 =
                animus::script::Evaluate("1 + 2 * 3", nullptr, 0);
            oRecord(r1.bValid && r1.u64Value == 7, "expr.precedence");

            const animus::script::ExprResult r2 =
                animus::script::Evaluate("(1 << 4) + 3", nullptr, 0);
            oRecord(r2.bValid && r2.u64Value == 19, "expr.paren_shift");

            const animus::script::ExprResult r3 =
                animus::script::Evaluate("0x10 ^ 0x30", nullptr, 0);
            oRecord(r3.bValid && r3.u64Value == 0x20, "expr.hex_xor");

            const animus::script::ExprResult r4 =
                animus::script::Evaluate("1 > 2 ? 10 : 20", nullptr, 0);
            oRecord(r4.bValid && r4.u64Value == 20, "expr.ternary");

            const animus::script::ExprResult r5 =
                animus::script::Evaluate("~0 & 0x7f", nullptr, 0);
            oRecord(r5.bValid && r5.u64Value == 0x7f, "expr.andnot");

            const animus::script::ExprResult r6 =
                animus::script::Evaluate("1 << 63", nullptr, 0);
            oRecord(r6.bValid && r6.u64Value == (1ull << 63),
                    "expr.shift_msb");

            const animus::script::ExprResult r7 =
                animus::script::Evaluate("1 + ", nullptr, 0);
            oRecord(!r7.bValid, "expr.trailing_junk");

            const animus::script::ExprVar aVars[] = {
                { "a", 6 }, { "b", 7 }
            };
            const animus::script::ExprResult r8 =
                animus::script::Evaluate("a * b", aVars, 2);
            oRecord(r8.bValid && r8.u64Value == 42, "expr.variables");
        }

        if ((u32Mask & ANIMUS_SELFTEST_SHAPESHIFT) != 0) {
            // Apply_Config is now reachable from the SHAPESHIFT_SET IOCTL;
            // exercise the Q48 math without hardware. bActive=false keeps
            // Apply_Config from touching a CpuidFilter (this local instance
            // has none), while Adjust_Tsc still honours eTscMode.
            animus::spoof::Shapeshift oShape;
            animus::spoof::ShapeshiftConfig oCfg = {};
            oCfg.bActive = false;

            oShape.Apply_Config(oCfg);
            oRecord(oShape.Adjust_Tsc(1000) == 1000, "shapeshift.passthrough");

            oCfg.eTscMode = animus::spoof::TscMode::SCALE;
            oCfg.u64TscScaleMul = 2ull << 48;
            oShape.Apply_Config(oCfg);
            oRecord(oShape.Adjust_Tsc(1000) == 2000, "shapeshift.scale_2x");

            oCfg.u64TscScaleMul = 3ull << 47;  // 1.5x
            oShape.Apply_Config(oCfg);
            oRecord(oShape.Adjust_Tsc(1000) == 1500, "shapeshift.scale_1_5x");

            oCfg.eTscMode = animus::spoof::TscMode::OFFSET;
            oCfg.i64TscOffset = 50;
            oShape.Apply_Config(oCfg);
            oRecord(oShape.Adjust_Tsc(1000) == 1050, "shapeshift.offset");
        }

        // Opt-in only - see ANIMUS_SELFTEST_HARDWARE in ioctl.hpp.
        if ((u32Mask & ANIMUS_SELFTEST_HARDWARE) != 0) {
            animus::selftest::Run_Hardware_Checks(pOut, &Hw_Report_Cb);
        }

        ANIMUS_INFO("selftest mask=0x%x passed=%u failed=%u skipped=%u",
                    u32Mask, pOut->u32Passed, pOut->u32Failed, pOut->u32Skipped);
        ulWritten = sizeof(AnimusSelfTestOut);
        break;
    }

    // ---- EXIT_TRACE_SET: enable/disable the optional exit-trace ring -----------
    case ANIMUS_IOCTL_EXIT_TRACE_SET: {
        static_assert(ANIMUS_EXIT_TRACE_MAX == animus::trace::ExitTrace::RING_SIZE,
                      "IOCTL/module trace ring size mismatch");
        if (ulInLen < sizeof(AnimusExitTraceSetIn)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const auto oIn = *static_cast<const AnimusExitTraceSetIn*>(pBuf);

        animus::trace::ExitTraceConfig oCfg;
        oCfg.bEnabled     = (oIn.u32Enabled != 0);
        oCfg.u64TargetPid = oIn.u64TargetPid;
        const Status eStatus = animus::trace::Exit_Trace().Configure(oCfg);
        if (eStatus != Status::OK)
            eNt = STATUS_INVALID_PARAMETER;
        else
            ANIMUS_INFO("exit trace %s (targetpid=%llu)",
                        oCfg.bEnabled ? "enabled" : "disabled",
                        static_cast<unsigned long long>(oCfg.u64TargetPid));
        break;
    }

    // ---- EXIT_TRACE_DRAIN: drain and discard buffered exit records ---------------
    case ANIMUS_IOCTL_EXIT_TRACE_DRAIN: {
        if (ulOutLen < sizeof(AnimusExitTraceDrainOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        // The ring is 10 KiB - too large for a kernel stack frame, so stage
        // through nonpaged pool while we translate record-by-record.
        // ExAllocatePoolWithTag is marked deprecated by recent WDK headers in
        // favour of ExAllocatePool2, which only exists on Win10 2004+. This
        // driver targets Windows 7, so the legacy API is intentional; suppress
        // the deprecation (C4996) locally, matching platform::Pool_Alloc.
#pragma warning(push)
#pragma warning(disable: 4996)
        animus::trace::ExitTraceEntry* pEntries = static_cast<animus::trace::ExitTraceEntry*>(
            ExAllocatePoolWithTag(NonPagedPoolNx,
                                  sizeof(*pEntries) * ANIMUS_EXIT_TRACE_MAX,
                                  'yarT'));
#pragma warning(pop)
        if (!pEntries) {
            eNt = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        auto* pOut = static_cast<AnimusExitTraceDrainOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));
        RtlZeroMemory(pEntries, sizeof(*pEntries) * ANIMUS_EXIT_TRACE_MAX);

        const u32 u32Got = animus::trace::Exit_Trace().Drain(
            pEntries, ANIMUS_EXIT_TRACE_MAX);

        pOut->u32Count     = u32Got;
        pOut->u32Overflows = animus::trace::Exit_Trace().Overflow_Count();
        pOut->u64Written   = animus::trace::Exit_Trace().Total_Records();

        for (u32 i = 0; i < u32Got; ++i) {
            const animus::trace::ExitTraceEntry& rEntry = pEntries[i];
            pOut->aEntries[i].u64Tsc     = rEntry.u64Tsc;
            pOut->aEntries[i].u64Rip     = rEntry.u64Rip;
            pOut->aEntries[i].u64Cr3     = rEntry.u64Cr3;
            pOut->aEntries[i].u64Pid     = rEntry.u64Pid;
            pOut->aEntries[i].u32CoreId  = rEntry.u32CoreId;
            pOut->aEntries[i].u32Vendor  = rEntry.u16Vendor;
            pOut->aEntries[i].u32Reason  = rEntry.u32Reason;
        }
        ExFreePoolWithTag(pEntries, 'yarT');
        ulWritten = sizeof(AnimusExitTraceDrainOut);
        break;
    }

    // ---- EXIT_TRACE_STATS: read config + counters without draining ---------------
    case ANIMUS_IOCTL_EXIT_TRACE_STATS: {
        if (ulOutLen < sizeof(AnimusExitTraceStatsOut)) {
            eNt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto* pOut = static_cast<AnimusExitTraceStatsOut*>(pBuf);
        RtlZeroMemory(pOut, sizeof(*pOut));

        const animus::trace::ExitTraceConfig& rCfg =
            animus::trace::Exit_Trace().Get_Config();
        pOut->u32Enabled    = rCfg.bEnabled ? 1u : 0u;
        pOut->u32Overflows  = animus::trace::Exit_Trace().Overflow_Count();
        pOut->u64TargetPid  = rCfg.u64TargetPid;
        pOut->u64Written    = animus::trace::Exit_Trace().Total_Records();
        ulWritten = sizeof(AnimusExitTraceStatsOut);
        break;
    }

    default:
        ANIMUS_WARN("unknown IOCTL 0x%x", ulCode);
        eNt = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    pIrp->IoStatus.Status      = eNt;
    pIrp->IoStatus.Information = ulWritten;
    IoCompleteRequest(pIrp, IO_NO_INCREMENT);
    return eNt;
}

} // namespace (anonymous)

// ---- Device lifecycle -------------------------------------------------------

NTSTATUS Create_Device(PDRIVER_OBJECT pDriver) {
    UNICODE_STRING usDevice;
    UNICODE_STRING usSymlink;
    RtlInitUnicodeString(&usDevice,  ANIMUS_DEVICE_NAME);
    RtlInitUnicodeString(&usSymlink, ANIMUS_SYMLINK_NAME);

    // SDDL: allow GENERIC_ALL to SYSTEM (SY) and Administrators (BA) only.
    UNICODE_STRING usSddl;
    RtlInitUnicodeString(&usSddl,
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    NTSTATUS eNt = IoCreateDeviceSecure(
        pDriver, 0, &usDevice,
        FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
        FALSE, &usSddl, nullptr, &g_pDevice);

    if (!NT_SUCCESS(eNt)) {
        ANIMUS_ERR("IoCreateDevice failed: 0x%x", eNt);
        return eNt;
    }

    // METHOD_BUFFERED only - mark the device accordingly.
    g_pDevice->Flags |= DO_BUFFERED_IO;
    g_pDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    eNt = IoCreateSymbolicLink(&usSymlink, &usDevice);
    if (!NT_SUCCESS(eNt)) {
        ANIMUS_ERR("IoCreateSymbolicLink failed: 0x%x", eNt);
        IoDeleteDevice(g_pDevice);
        g_pDevice = nullptr;
        return eNt;
    }

    pDriver->MajorFunction[IRP_MJ_CREATE]         = On_Create_Close;
    pDriver->MajorFunction[IRP_MJ_CLOSE]          = On_Create_Close;
    pDriver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = On_Device_Control;

    ANIMUS_INFO("control device created: %wZ", &usSymlink);
    return STATUS_SUCCESS;
}

void Destroy_Device(PDRIVER_OBJECT pDriver) {
    UNREFERENCED_PARAMETER(pDriver);
    UNICODE_STRING usSymlink;
    RtlInitUnicodeString(&usSymlink, ANIMUS_SYMLINK_NAME);
    IoDeleteSymbolicLink(&usSymlink);

    if (g_pDevice) {
        IoDeleteDevice(g_pDevice);
        g_pDevice = nullptr;
    }
    ANIMUS_INFO("control device destroyed");
}

} // namespace animus::driver
