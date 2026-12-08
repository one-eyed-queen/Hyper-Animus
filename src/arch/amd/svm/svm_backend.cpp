// SPDX-License-Identifier: MIT
#include "svm_backend.hpp"
#include "svm_defs.hpp"
#include "vmcb.hpp"
#include "../npt/npt.hpp"
#include "../../x86/msr_defs.hpp"
#include "../../x86/cpuid_defs.hpp"
#include "../../../core/vcpu.hpp"
#include "../../../core/exit/exit_dispatch.hpp"
#include "../../../platform/cpu/cpuid.hpp"
#include "../../../platform/cpu/msr.hpp"
#include "../../../platform/cpu/control_regs.hpp"
#include "../../../platform/cpu/cpu_asm.hpp"
#include "../../../platform/memory/contiguous.hpp"
#include "../../../platform/memory/pool.hpp"
#include "../../../platform/codex/codex.hpp"
#include "../../../shared/bits.hpp"
#include "../../../core/filter/filter.hpp"
#include "../../../core/hook/hook.hpp"
#include "../../../core/spoof/shapeshift.hpp"
#include "../../../core/spoof/timing_jitter.hpp"
#include "../../../core/event/event_inject.hpp"
#include "../../../core/hypercall/hypercall.hpp"
#include "../../../shared/address.hpp"
#include "../../../platform/apic/apic.hpp"
#include "../../../core/debug/debug_state.hpp"
#include "../../../core/emulate/syscall_emu.hpp"
#include "../../../core/emulate/syscall_log.hpp"
#include "../../../core/emulate/after_scrub.hpp"
#include "../../../core/evade/evade.hpp"
#include "../../../core/idt/idt_guard.hpp"
#include "../../../core/trace/exit_trace.hpp"
#include "../../../core/spoof/smbios_wmi.hpp"
#include "../../../core/process/process_track.hpp"
#include "../../../platform/memory/guest_va.hpp"
#include "../../../platform/smp/smp.hpp"
#include "../../../core/script/expr.hpp"

namespace animus::amd {

class SvmBackend;

struct SvmState {
    u64   aGuestGprs[16];      // 0x00
    u64   u64GuestRip;         // 0x80
    u64   u64GuestRsp;         // 0x88
    u64   u64GuestRflags;      // 0x90
    u64   u64ExitVm;           // 0x98
    Paddr paVmcb;              // 0xA0  physical addr of VMCB (consumed by VMRUN)
    u64   u64HostRsp;          // 0xA8  saved host RSP for teardown
    Vmcb* pVmcbAsm;            // 0xB0  virtual addr, used by asm to set guest RSP
    Vcpu*          pVcpu;
    Vmcb*          pVmcb;
    SvmHostSaveArea* pHostSave;
    Paddr          paHostSave;
    void*          pMsrpm;
    Paddr          paMsrpm;
    void*          pIopm;
    Paddr          paIopm;
    u8*            pHostStack;
    filter::CpuidFilter*   pCpuidFilter;
    hook::HookManager*     pHookManager;
    spoof::Shapeshift*     pShapeshift;
    SvmBackend*            pBackend;

    // VMX gets CR0 read/write
    // round-trip consistency for free from hardware (VMCS CR0_READ_SHADOW
    // holds the guest-requested value while the real CR0 stays enforced).
    // SVM has no equivalent register, so without this field, enforcing
    // PE/NE/PG on write (the O fix above) would make a guest's own
    // "MOV CR0, rax" / "MOV rax, CR0" round-trip return a different value
    // than it just wrote - exactly the kind of debuggee-visible anomaly
    // this project's transparency work exists to close. Always
    // maintained (not gated behind Shapeshift's optional CrShadow), same
    // as VMX's hardware shadow is unconditional.
    u64 u64Cr0GuestView;
};

static constexpr u32 MSRPM_SIZE = 0x2000;
static constexpr u32 IOPM_SIZE  = 0x3000;  // 12 KB covers all 64K I/O ports

// Forward declaration so SvmBackend can grant it friendship below. The
// exit handler reaches into SvmBackend's private lazy-apply state (dirty
// flags, change queues, cached address width, ...) on every VM-exit;
// without this friend declaration every one of those accesses is a
// private-member violation that fails to compile.
extern "C" bool Handle_Svm_Exit(SvmState* pState);

// -----------------------------------------------------------------------
// Asm declarations
// -----------------------------------------------------------------------
extern "C" {
bool Asm_Svm_Run(SvmState* pState);
void Svm_Guest_Entry();
void Asm_Vmmcall();
}

// -----------------------------------------------------------------------
// GDT helpers (same logic as VMX)
// -----------------------------------------------------------------------
namespace {

void Fill_Vmcb_Seg(VmcbSeg& rSeg, u16 u16Sel, u64 u64GdtBase) {
    rSeg.u16Selector = u16Sel;
    if (u16Sel == 0) {
        rSeg.u16Attrib = 0;
        rSeg.u32Limit  = 0;
        rSeg.u64Base   = 0;
        return;
    }
    const auto* p = reinterpret_cast<const u8*>(u64GdtBase + (u16Sel & ~7));
    rSeg.u64Base  = static_cast<u64>(p[2]) | (static_cast<u64>(p[3]) << 8) |
                    (static_cast<u64>(p[4]) << 16) | (static_cast<u64>(p[7]) << 24);
    rSeg.u32Limit = static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) |
                    (static_cast<u32>(p[6] & 0x0F) << 16);
    rSeg.u16Attrib = static_cast<u16>(
        static_cast<u32>(p[5]) | (static_cast<u32>(p[6] & 0xF0) << 8));
    if (!(rSeg.u16Attrib & 0x10)) {
        const auto* pH = reinterpret_cast<const u32*>(p + 8);
        rSeg.u64Base |= static_cast<u64>(*pH) << 32;
    }
    if (rSeg.u16Attrib & 0x8000)
        rSeg.u32Limit = (rSeg.u32Limit << 12) | 0xFFF;
}

void Free_Svm_State(SvmState* p) {
    if (!p) return;
    mem::Contiguous_Free(p->pIopm);
    mem::Contiguous_Free(p->pMsrpm);
    mem::Contiguous_Free(p->pHostSave);
    mem::Contiguous_Free(p->pVmcb);
    mem::Pool_Free(p->pHostStack);
    mem::Pool_Free(p);
}

// Fixed instruction lengths for NRIPS-absent CPUs.
u64 Svm_Insn_Len(u64 u64ExitCode) {
    switch (u64ExitCode) {
    case VMEXIT_CPUID:   return 2;  // 0F A2
    case VMEXIT_MSR:     return 2;  // 0F 32 (RDMSR) / 0F 30 (WRMSR)
    case VMEXIT_VMRUN:   return 3;  // 0F 01 D8
    case VMEXIT_VMMCALL: return 3;  // 0F 01 D9
    case VMEXIT_VMLOAD:  return 3;  // 0F 01 DA
    case VMEXIT_VMSAVE:  return 3;  // 0F 01 DB
    case VMEXIT_STGI:    return 3;  // 0F 01 DC
    case VMEXIT_CLGI:    return 3;  // 0F 01 DD
    case VMEXIT_HLT:     return 1;  // F4
    case VMEXIT_RDTSC:   return 2;  // 0F 31
    case VMEXIT_RDPMC:   return 2;  // 0F 33
    case VMEXIT_INVD:    return 2;  // 0F 08
    case VMEXIT_WBINVD:  return 2;  // 0F 09
    case VMEXIT_PAUSE:   return 2;  // F3 90
    case VMEXIT_INVLPGA: return 3;  // 0F 01 DF
    case VMEXIT_SKINIT:  return 3;  // 0F 01 DE
    case VMEXIT_RDTSCP:  return 3;  // 0F 01 F9
    case VMEXIT_XSETBV:  return 3;  // 0F 01 D1
    case VMEXIT_MONITOR: return 3;  // 0F 01 C8
    case VMEXIT_MWAIT:   return 3;  // 0F 01 C9
    default:             return 0;
    }
}

void Advance_Rip(VmcbControlArea& rCtl, VmcbStateSave& rSave) {
    if (rCtl.u64NextRip != 0) {
        rSave.u64Rip = rCtl.u64NextRip;
    } else if (rCtl.u8FetchedInsLen != 0) {
        rSave.u64Rip += rCtl.u8FetchedInsLen;
    } else {
        const u64 u64Len = Svm_Insn_Len(rCtl.u64ExitCode);
        rSave.u64Rip += u64Len;
    }
}

// CR/DR-access ExitInfo1 encodes the operand GPR with
// the standard register-field encoding, where 0 = RAX and 4 = RSP.
// SvmState::aGuestGprs never stores either - VMRUN auto-saves/restores
// RAX via the VMCB state-save area, and RSP lives in oSave.u64Rsp, not
// in the manually-saved GPR array. Reading/writing aGuestGprs[0] or [4]
// directly touches stale memory instead of the real guest RAX/RSP.
static inline u64 Read_Cr_Dr_Gpr(u32 u32Gpr, const SvmState* pState, const Vmcb& rVmcb) {
    if (u32Gpr == 0) return rVmcb.oSave.u64Rax;
    if (u32Gpr == 4) return rVmcb.oSave.u64Rsp;
    return pState->aGuestGprs[u32Gpr];
}

static inline void Write_Cr_Dr_Gpr(u32 u32Gpr, SvmState* pState, Vmcb& rVmcb, u64 u64Val) {
    if (u32Gpr == 0) { rVmcb.oSave.u64Rax = u64Val; return; }
    if (u32Gpr == 4) { rVmcb.oSave.u64Rsp = u64Val; return; }
    pState->aGuestGprs[u32Gpr] = u64Val;
}

// Debuggee transparency - see VMX's Is_Emulated_Instruction_Exit for the
// full explanation: these exit codes are all instructions we emulate in
// software (via Advance_Rip) rather than let the CPU retire, so a guest-
// set RFLAGS.TF never raises the #DB it would on real hardware unless we
// inject it ourselves.
static bool Is_Emulated_Instruction_Exit(u64 u64Code) {
    switch (u64Code) {
    case VMEXIT_CPUID:
    case VMEXIT_MSR:
    case VMEXIT_VMMCALL:
    case VMEXIT_IOIO:
    case VMEXIT_RDTSC:
    case VMEXIT_RDTSCP:
    case VMEXIT_RDPMC:
    case VMEXIT_WBINVD:
    case VMEXIT_INVLPG:
    case VMEXIT_XSETBV:
    case VMEXIT_HLT:
    case VMEXIT_MWAIT_COND:
    case VMEXIT_PAUSE:
        return true;
    default:
        return (u64Code >= VMEXIT_CR0_READ && u64Code <= VMEXIT_CR0_READ + 15) ||
               (u64Code >= VMEXIT_CR0_WRITE && u64Code <= VMEXIT_CR0_WRITE + 15) ||
               (u64Code >= VMEXIT_DR0_READ && u64Code <= VMEXIT_DR0_READ + 15) ||
               (u64Code >= VMEXIT_DR0_WRITE && u64Code <= VMEXIT_DR0_WRITE + 15) ||
               (u64Code >= VMEXIT_GDTR_WRITE && u64Code <= VMEXIT_TR_WRITE);
    }
}

} // namespace

// Forward declaration: see the VMX backend for the rationale. The class
// must be complete before the exit body below so its private lazy-apply
// state is accessible.
static bool Handle_Svm_Exit_Body(SvmState* pState);

// -----------------------------------------------------------------------
// SvmBackend
//
// Same structural reason as VmxBackend: SvmState::pBackend is typed as
// animus::amd::SvmBackend (forward declared above), so this class must live
// in animus::amd, not an anonymous namespace - otherwise the exit handler's
// pBackend->member accesses see only the incomplete forward declaration, and
// the friend declaration names a function in the unnamed namespace instead of
// the real exit handler.
// -----------------------------------------------------------------------
class SvmBackend final : public IVirtualization {
    friend bool Handle_Svm_Exit_Body(SvmState* pState);

public:
    Status Probe() override {
        ANIMUS_TRACE_FN();
        const u32 u32ExtEcx = cpu::Cpuid(x86::CPUID_EXT_FEATURES).u32Ecx;
        if (!Test_Bit(u32ExtEcx, x86::CPUID_EXT_ECX_SVM)) {
            ANIMUS_ERR("SVM not reported by CPUID");
            return Status::NOT_SUPPORTED;
        }
        const u64 u64VmCr = cpu::Read_Msr(x86::MSR_VM_CR);
        if (u64VmCr & x86::VM_CR_SVMDIS) {
            ANIMUS_ERR("SVM disabled by firmware");
            return Status::DISABLED_BY_FIRMWARE;
        }

        m_oAddrWidth.Init();
        ANIMUS_INFO("SVM: MAXPHYADDR=%u virt=%u bits",
                     m_oAddrWidth.u8PhysBits, m_oAddrWidth.u8VirtBits);

        const auto oSvm = cpu::Cpuid(x86::CPUID_SVM_FEATURES);
        m_bHasNpt   = Test_Bit(oSvm.u32Edx, x86::CPUID_SVM_EDX_NP);
        m_bHasNrips = Test_Bit(oSvm.u32Edx, x86::CPUID_SVM_EDX_NRIPS);
        ANIMUS_INFO("SVM features: NPT=%u NRIPS=%u", m_bHasNpt, m_bHasNrips);

        if (!m_bHasNrips)
            ANIMUS_WARN("NRIPS absent; using fixed instruction lengths for RIP advance");

        if (m_bHasNpt) {
            const Status eNpt = m_oNpt.Build_Identity_Map();
            if (eNpt != Status::OK) {
                // Fallback: match the VMX path - degrade to the existing
                // no-SLAT mode instead of aborting setup. Hook/W^X callers
                // already gate on Has_Ept_Npt().
                ANIMUS_ERR("NPT build failed; running without SLAT");
                m_bHasNpt = false;
            } else {
                m_oHooks.Init(&m_oNpt);
            }
        } else {
            ANIMUS_WARN("NPT not available; running without SLAT");
        }

        m_oCpuid.Register(1, filter::CpuidFilter::SUBLEAF_ANY,
                          filter::CpuidFilter::Filter_Hide_Hv_Bit);
        m_oCpuid.Register(0x40000000, filter::CpuidFilter::SUBLEAF_ANY,
                          filter::CpuidFilter::Filter_Hv_Vendor);

        m_oShape.Init(&m_oCpuid);
        m_oShape.Register_Cpuid_Filters();

        // the MSR-intercept queue and CPUID-override
        // array are shared across every LP's VM-exit handler plus the
        // IOCTL producer thread; both need real mutual exclusion.
        KeInitializeSpinLock(&m_oMsrQueueLock);
        KeInitializeSpinLock(&m_oIoQueueLock);
        KeInitializeSpinLock(&m_oCpuidLock);

        ANIMUS_INFO("SVM available");
        return Status::OK;
    }

    Status Enable_On_Cpu() override {
        u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
        cpu::Write_Msr(x86::IA32_EFER, u64Efer | EFER_SVME);
        return Status::OK;
    }

    void Disable_On_Cpu(Vcpu& oVcpu) override {
        if (oVcpu.pVendorState) {
            Asm_Vmmcall();
            auto* p = static_cast<SvmState*>(oVcpu.pVendorState);
            Free_Svm_State(p);
            oVcpu.pVendorState = nullptr;
        } else {
            u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
            if (u64Efer & EFER_SVME)
                cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
        }
    }

    Status Setup_Vcpu(Vcpu& oVcpu) override {
        ANIMUS_TRACE_FN();

        auto* pState = static_cast<SvmState*>(mem::Pool_Alloc(sizeof(SvmState)));
        if (!pState) return Status::OUT_OF_MEMORY;
        RtlZeroMemory(pState, sizeof(SvmState));
        pState->pVcpu = &oVcpu;

        // VMCB
        pState->pVmcb = static_cast<Vmcb*>(mem::Contiguous_Alloc(sizeof(Vmcb)));
        if (!pState->pVmcb) { Free_Svm_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paVmcb   = mem::Virt_To_Phys(pState->pVmcb);
        pState->pVmcbAsm = pState->pVmcb;

        // Host-save area
        pState->pHostSave = static_cast<SvmHostSaveArea*>(mem::Contiguous_Alloc(PAGE_SIZE));
        if (!pState->pHostSave) { Free_Svm_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paHostSave = mem::Virt_To_Phys(pState->pHostSave);
        cpu::Write_Msr(x86::MSR_VM_HSAVE_PA, pState->paHostSave);

        // MSRPM - defaults to pass-through, then intercept specific MSRs.
        pState->pMsrpm = mem::Contiguous_Alloc(MSRPM_SIZE);
        if (!pState->pMsrpm) { Free_Svm_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paMsrpm = mem::Virt_To_Phys(pState->pMsrpm);
        {
            void* pPm = pState->pMsrpm;
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_EFER, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::MSR_VM_CR, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::MSR_VM_HSAVE_PA, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_SYSENTER_CS, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_SYSENTER_ESP, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_SYSENTER_EIP, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_FS_BASE, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_GS_BASE, true, true);
            filter::MsrFilter::Set_Svm_Intercept(pPm, x86::IA32_KERNEL_GS_BASE, true, true);
        }

        // IOPM - all zeros = pass through all I/O ports.
        pState->pIopm = mem::Contiguous_Alloc(IOPM_SIZE);
        if (!pState->pIopm) { Free_Svm_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paIopm = mem::Virt_To_Phys(pState->pIopm);

        // Host stack (not strictly needed for SVM since VMRUN uses the current
        // stack as host stack, but reserving one for consistency)
        pState->pHostStack = static_cast<u8*>(mem::Pool_Alloc(0x6000));
        if (!pState->pHostStack) { Free_Svm_State(pState); return Status::OUT_OF_MEMORY; }
        RtlZeroMemory(pState->pHostStack, 0x6000);

        // ------ VMCB control area ------
        Vmcb& rVmcb = *pState->pVmcb;

        rVmcb.oControl.u16InterceptCrRead  = 0xFFFF;
        rVmcb.oControl.u16InterceptCrWrite = 0xFFFF;
        rVmcb.oControl.u16InterceptDrRead  = 0xFFFF;
        rVmcb.oControl.u16InterceptDrWrite = 0xFFFF;

        rVmcb.oControl.u32Intercept1 =
            (1u << 14) |        // RDTSC
            (1u << 15) |        // RDPMC
            (1u << 18) |        // CPUID
            (1u << 22) |        // INVD
            (1u << 23) |        // PAUSE
            (1u << 24) |        // HLT
            (1u << 25) |        // INVLPG
            (1u << 27);         // IOIO_PROT

        rVmcb.oControl.u32Intercept2 =
            (1u << 0) |         // VMRUN (required by architecture)
            (1u << 1) |         // VMMCALL (for shutdown)
            (1u << 2) |         // VMLOAD
            (1u << 3) |         // VMSAVE
            (1u << 4) |         // STGI
            (1u << 5) |         // CLGI
            (1u << 6) |         // SKINIT
            (1u << 7) |         // RDTSCP
            (1u << 8) |         // INVLPGA
            (1u << 9) |         // WBINVD
            (1u << 10) |        // MONITOR
            (1u << 11) |        // MWAIT unconditional
            (1u << 12);         // MWAIT conditional

        rVmcb.oControl.u32Intercept3 =
            (1u << 1);          // XSETBV

        // ASID: assign per-VCPU (CPU index + 1) to avoid unnecessary TLB flushes.
        // ASID 0 is reserved for the host.  Max ASIDs from CPUID 0x8000000A EBX.
        rVmcb.oControl.u32Asid       = oVcpu.u32Index + 1;
        rVmcb.oControl.u32TlbControl = 1;
        rVmcb.oControl.u64MsrpmBase  = pState->paMsrpm;
        rVmcb.oControl.u64IopmBase   = pState->paIopm;

        if (m_bHasNpt) {
            rVmcb.oControl.u64NpEnable = 1;
            rVmcb.oControl.u64NCr3     = m_oNpt.Root_Pointer();
        }

        // TSC offset: write Shapeshift's offset into the VMCB so the CPU
        // applies it at hardware level (no exit needed for RDTSC).
        if (m_oShape.Tsc_Mode() == spoof::TscMode::OFFSET) {
            rVmcb.oControl.u64TscOffset = static_cast<u64>(m_oShape.Tsc_Offset());
        }
        // TscMode::SCALE has no hardware-level equivalent here: AMD's TSC-
        // ratio scaling needs TscRateMsr support (CPUID 0x8000000A:EDX[4])
        // and the TSC_RATIO MSR, neither of which this backend probes for
        // or exposes (unlike VMX's CPU_BASED2_TSC_SCALING, already wired).
        // Adjust_Tsc (shared, vendor-agnostic) still applies the configured
        // ratio correctly whenever RDTSC/RDTSCP is intercepted - only the
        // non-intercepted native-RDTSC path is unscaled on this vendor.

        // ------ VMCB guest state = current CPU state ------
        cpu::DescTableReg oGdtr = {}, oIdtr = {};
        cpu::Asm_Sgdt(&oGdtr);
        cpu::Asm_Sidt(&oIdtr);

        Fill_Vmcb_Seg(rVmcb.oSave.oEs,   cpu::Asm_Read_Es(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oCs,   cpu::Asm_Read_Cs(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oSs,   cpu::Asm_Read_Ss(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oDs,   cpu::Asm_Read_Ds(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oFs,   cpu::Asm_Read_Fs(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oGs,   cpu::Asm_Read_Gs(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oTr,   cpu::Asm_Read_Tr(),   oGdtr.u64Base);
        Fill_Vmcb_Seg(rVmcb.oSave.oLdtr, cpu::Asm_Read_Ldtr(), oGdtr.u64Base);

        rVmcb.oSave.oGdtr.u64Base  = oGdtr.u64Base;
        rVmcb.oSave.oGdtr.u32Limit = oGdtr.u16Limit;
        rVmcb.oSave.oIdtr.u64Base  = oIdtr.u64Base;
        rVmcb.oSave.oIdtr.u32Limit = oIdtr.u16Limit;

        rVmcb.oSave.oFs.u64Base = cpu::Read_Msr(x86::IA32_FS_BASE);
        rVmcb.oSave.oGs.u64Base = cpu::Read_Msr(x86::IA32_GS_BASE);

        rVmcb.oSave.u64Cr0 = cpu::Read_Cr0();
        pState->u64Cr0GuestView = rVmcb.oSave.u64Cr0;   // shadow starts in sync
        rVmcb.oSave.u64Cr3 = cpu::Read_Cr3();
        rVmcb.oSave.u64Cr4 = cpu::Read_Cr4();
        rVmcb.oSave.u64Cr2 = __readcr2();
        rVmcb.oSave.u64Dr7 = __readdr(7);
        rVmcb.oSave.u64Dr6 = __readdr(6);

        const u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
        rVmcb.oSave.u64Efer    = u64Efer | EFER_SVME;
        oVcpu.u64GuestEferShadow = rVmcb.oSave.u64Efer;
        rVmcb.oSave.u64Rflags  = __readeflags();
        rVmcb.oSave.u64Rax     = 0;

        rVmcb.oSave.u64Star        = cpu::Read_Msr(x86::IA32_STAR);
        rVmcb.oSave.u64Lstar       = cpu::Read_Msr(x86::IA32_LSTAR);
        rVmcb.oSave.u64Cstar       = cpu::Read_Msr(x86::IA32_CSTAR);
    rVmcb.oSave.u64Cstar2      = rVmcb.oSave.u64Cstar;
        rVmcb.oSave.u64Sfmask      = cpu::Read_Msr(x86::IA32_SFMASK);
        rVmcb.oSave.u64KernGsBase  = cpu::Read_Msr(x86::IA32_KERNEL_GS_BASE);
        rVmcb.oSave.u64SysenterCs  = cpu::Read_Msr(x86::IA32_SYSENTER_CS);
        rVmcb.oSave.u64SysenterEsp = cpu::Read_Msr(x86::IA32_SYSENTER_ESP);
        rVmcb.oSave.u64SysenterEip = cpu::Read_Msr(x86::IA32_SYSENTER_EIP);
        rVmcb.oSave.u64GuestPat    = cpu::Read_Msr(x86::IA32_PAT);
        rVmcb.oSave.u64DbgCtl      = cpu::Read_Msr(x86::IA32_DEBUGCTL);

        // Guest RIP = Svm_Guest_Entry (asm label): on first VMRUN the guest
        // pops saved regs and returns success, entering guest mode.
        // Guest RSP set by asm stub just before VMRUN.
        rVmcb.oSave.u64Rip = reinterpret_cast<u64>(Svm_Guest_Entry);

        pState->pCpuidFilter = &m_oCpuid;
        pState->pHookManager = m_bHasNpt ? &m_oHooks : nullptr;
        pState->pShapeshift  = &m_oShape;
        pState->pBackend     = this;
        oVcpu.pVendorState = pState;
        oVcpu.pSlat        = m_bHasNpt ? &m_oNpt : nullptr;

        Asm_Svm_Run(pState);

        ANIMUS_DEBUG("[LP %u] SVM guest mode active", oVcpu.u32Index);
        return Status::OK;
    }

    Status Run(Vcpu&) override { return Status::OK; }

    ExitReason Classify_Exit(const Vcpu& oVcpu) override {
        auto* p = static_cast<const SvmState*>(oVcpu.pVendorState);
        if (!p || !p->pVmcb) return ExitReason::UNKNOWN;
        const u64 c = p->pVmcb->oControl.u64ExitCode;
        switch (c) {
        case VMEXIT_CPUID:    return ExitReason::CPUID;
        case VMEXIT_MSR:      return ExitReason::RDMSR;
        case VMEXIT_VMMCALL:  return ExitReason::VMCALL;
        case VMEXIT_NPF:      return ExitReason::EPT_NPT_FAULT;
        case VMEXIT_SHUTDOWN: return ExitReason::TRIPLE_FAULT;
        case VMEXIT_INTR:     return ExitReason::EXTERNAL_INTERRUPT;
        case VMEXIT_NMI:      return ExitReason::NMI;
        case VMEXIT_HLT:      return ExitReason::HLT;
        case VMEXIT_IOIO:     return ExitReason::IO_INSTRUCTION;
        case VMEXIT_RDTSC:    return ExitReason::RDTSC;
        case VMEXIT_RDTSCP:   return ExitReason::RDTSCP;
        case VMEXIT_INVD:     return ExitReason::INVD;
        case VMEXIT_WBINVD:   return ExitReason::WBINVD;
        case VMEXIT_INVLPG:   return ExitReason::INVLPG;
        case VMEXIT_RDPMC:    return ExitReason::RDPMC;
        case VMEXIT_PAUSE:    return ExitReason::PAUSE;
        case VMEXIT_XSETBV:  return ExitReason::XSETBV;
        case VMEXIT_MONITOR: return ExitReason::MONITOR;
        case VMEXIT_MWAIT:
        case VMEXIT_MWAIT_COND: return ExitReason::MWAIT;
        default:
            if (c >= VMEXIT_CR0_READ && c <= VMEXIT_CR0_READ + 15)
                return ExitReason::CR_ACCESS;
            if (c >= VMEXIT_CR0_WRITE && c <= VMEXIT_CR0_WRITE + 15)
                return ExitReason::CR_ACCESS;
            if (c >= VMEXIT_DR0_READ && c <= VMEXIT_DR0_READ + 15)
                return ExitReason::DR_ACCESS;
            if (c >= VMEXIT_DR0_WRITE && c <= VMEXIT_DR0_WRITE + 15)
                return ExitReason::DR_ACCESS;
            if (c >= VMEXIT_GDTR_READ && c <= VMEXIT_TR_READ)
                return ExitReason::DESCRIPTOR_TABLE;
            if (c >= VMEXIT_GDTR_WRITE && c <= VMEXIT_TR_WRITE)
                return ExitReason::DESCRIPTOR_TABLE;
            return ExitReason::UNKNOWN;
        }
    }

    const char* Name() const override { return "AMD-V (SVM)"; }
    hook::HookManager* Hook_Manager() override { return m_bHasNpt ? &m_oHooks : nullptr; }

    // Called once from Animus::Stop() after every LP is out of SVM: free
    // live shadow-hook pages, then the NPT paging structures. Both lived for
    // the static backend's whole lifetime and were never released before.
    void Destroy_Global_Resources() override {
        m_oHooks.Destroy();
        m_oNpt.Release();
    }
    bool Has_Ept_Npt() const override { return m_bHasNpt; }
    bool Has_Vpid_Asid() const override { return true; }  // SVM always has ASID

    void Set_Exception_Bitmap(u32 u32Bitmap) override {
        m_u32ExceptionBitmap = u32Bitmap;
        m_oExBmpDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }
    u32 Get_Exception_Bitmap() const override { return m_u32ExceptionBitmap; }

    Status Enable_Syscall_Hook() override {
        m_bSyscallHookActive = true;
        Set_Exception_Bitmap(m_u32ExceptionBitmap | (1u << event::VECTOR_UD));
        m_oSyscallHookDirty.Mark_All_Dirty(smp::Get_Lp_Count());
        return Status::OK;
    }

    Status Disable_Syscall_Hook() override {
        m_bSyscallHookActive = false;
        Set_Exception_Bitmap(m_u32ExceptionBitmap & ~(1u << event::VECTOR_UD));
        m_oSyscallHookDirty.Mark_All_Dirty(smp::Get_Lp_Count());
        return Status::OK;
    }

    bool Is_Syscall_Hook_Active() const { return m_bSyscallHookActive; }

    void Apply_Shapeshift_Config(const spoof::ShapeshiftConfig& rCfg) override {
        m_oShape.Apply_Config(rCfg);
    }

    // m_u32InterceptOnMask is a sticky absolute mask (see the lazy-apply
    // comment in the exit handler), not a transient delta.
    void Set_Intercept(u32 u32Code, bool bEnable) override {
        if (u32Code > 8) return;
        if (bEnable)
            InterlockedOr(reinterpret_cast<volatile long*>(&m_u32InterceptOnMask),
                          1u << u32Code);
        else
            InterlockedAnd(reinterpret_cast<volatile long*>(&m_u32InterceptOnMask),
                           ~(1u << u32Code));
        m_oIntDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    void Request_Immediate_Exit() override {
        apic::Send_Nmi_All_Ex_Self();
    }

    bool Has_Pml() const override { return false; }

    // (same race as VMX - see VmxBackend::Set_Msr_Intercept
    // for the full explanation): guard the count and dirty flag under one
    // spinlock so a producer's append-and-signal can never be torn apart
    // by the consumer's test-and-drain.
    // m_aMsrChanges is a persistent, deduplicated table (see the lazy-apply
    // comment in the exit handler) - never drained to empty.
    Status Set_Msr_Intercept(u32 u32Msr, bool bRead, bool bWrite) override {
        KIRQL oOldIrql;
        KeAcquireSpinLock(&m_oMsrQueueLock, &oOldIrql);
        const Status eStatus = Upsert_Msr_Change(u32Msr, bRead, bWrite, true);
        KeReleaseSpinLock(&m_oMsrQueueLock, oOldIrql);
        if (eStatus == Status::OK)
            m_oMsrDirty.Mark_All_Dirty(smp::Get_Lp_Count());
        return eStatus;
    }

    Status Clear_Msr_Intercept(u32 u32Msr, bool bRead, bool bWrite) override {
        KIRQL oOldIrql;
        KeAcquireSpinLock(&m_oMsrQueueLock, &oOldIrql);
        const Status eStatus = Upsert_Msr_Change(u32Msr, bRead, bWrite, false);
        KeReleaseSpinLock(&m_oMsrQueueLock, oOldIrql);
        if (eStatus == Status::OK)
            m_oMsrDirty.Mark_All_Dirty(smp::Get_Lp_Count());
        return eStatus;
    }

    // Add_Cpuid_Override (called at PASSIVE_LEVEL from an
    // IOCTL) and Filter_Cpuid_Override (called from every LP's VM-exit
    // CPUID handling, already at DISPATCH_LEVEL by that point) touch the
    // same array and count with no synchronization at all - a classic
    // unsynchronized shared-mutable-state bug, the same class as the
    // original HookManager finding, now reproduced here.
    Status Add_Cpuid_Override(const CpuidOverride& rOv) override {
        KIRQL oOldIrql;
        KeAcquireSpinLock(&m_oCpuidLock, &oOldIrql);
        Status eStatus = Status::OK;
        if (m_u32CpuidOverrideCount >= CPUID_OVERRIDE_MAX) {
            eStatus = Status::OUT_OF_MEMORY;
        } else {
            m_aCpuidOverrides[m_u32CpuidOverrideCount++] = rOv;
        }
        KeReleaseSpinLock(&m_oCpuidLock, oOldIrql);
        if (eStatus == Status::OK)
            m_oCpuid.Register(rOv.u32Leaf, rOv.u32Subleaf, Filter_Cpuid_Override, this);
        return eStatus;
    }

    static bool Filter_Cpuid_Override(u32 u32Leaf, u32 u32Subleaf,
                                      filter::CpuidResult& rResult, void* pCtx,
                                      u64 u64GuestCr3) {
        auto* pSelf = static_cast<SvmBackend*>(pCtx);
        KeAcquireSpinLockAtDpcLevel(&pSelf->m_oCpuidLock);
        bool bFound = false;
        for (u32 i = 0; i < pSelf->m_u32CpuidOverrideCount; ++i) {
            const auto& ov = pSelf->m_aCpuidOverrides[i];
            if (ov.u32Leaf != u32Leaf) continue;
            if (ov.u32Subleaf != 0xFFFFFFFFu && ov.u32Subleaf != u32Subleaf) continue;
            if (ov.u64TargetPid != 0) {
                u64 u64Pid = 0;
                if (!process::Process_Track().Is_Tracked_Cr3(u64GuestCr3, &u64Pid) ||
                    u64Pid != ov.u64TargetPid)
                    continue;
            }
            if (ov.u32Mask & 1) rResult.u32Eax = ov.u32Eax;
            if (ov.u32Mask & 2) rResult.u32Ebx = ov.u32Ebx;
            if (ov.u32Mask & 4) rResult.u32Ecx = ov.u32Ecx;
            if (ov.u32Mask & 8) rResult.u32Edx = ov.u32Edx;
            bFound = true;
            break;
        }
        KeReleaseSpinLockFromDpcLevel(&pSelf->m_oCpuidLock);
        return bFound;
    }

    // m_aIoChanges is a persistent, deduplicated table (see the lazy-apply
    // comment in the exit handler) guarded by m_oIoQueueLock - a plain
    // dirty flag can't safely guard a variable-length table.
    void Set_Io_Port_Intercept(u16 u16Port) override {
        KIRQL oOldIrql;
        KeAcquireSpinLock(&m_oIoQueueLock, &oOldIrql);
        Upsert_Io_Change(u16Port, true);
        KeReleaseSpinLock(&m_oIoQueueLock, oOldIrql);
        m_oIoDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    void Clear_Io_Port_Intercept(u16 u16Port) override {
        KIRQL oOldIrql;
        KeAcquireSpinLock(&m_oIoQueueLock, &oOldIrql);
        Upsert_Io_Change(u16Port, false);
        KeReleaseSpinLock(&m_oIoQueueLock, oOldIrql);
        m_oIoDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    // BSOD failsafe, this processor only (see IVirtualization::
    // Emergency_Devirtualize). Not Disable_On_Cpu: that does a cooperative
    // Asm_Vmmcall() round-trip and Pool_Alloc/Free, neither safe mid-crash.
    // AMD has no VMXOFF-equivalent - clearing EFER.SVME is the whole exit.
    void Emergency_Devirtualize() override {
        u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
        if (!(u64Efer & EFER_SVME))
            return;
        cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
    }

private:
    // Upserts (adds, or updates in place if the key is already present)
    // one entry in a persistent change table. Caller must hold the
    // matching queue lock. See VmxBackend's identical helpers.
    bool Upsert_Io_Change(u16 u16Port, bool bSet) {
        for (u32 i = 0; i < m_u32IoChangeCount; ++i) {
            if (m_aIoChanges[i].u16Port == u16Port) {
                m_aIoChanges[i].bSet = bSet;
                return true;
            }
        }
        if (m_u32IoChangeCount >= IO_CHANGE_QUEUE_SIZE) return false;
        m_aIoChanges[m_u32IoChangeCount++] = { u16Port, bSet };
        return true;
    }

    Status Upsert_Msr_Change(u32 u32Msr, bool bRead, bool bWrite, bool bSet) {
        for (u32 i = 0; i < m_u32MsrChangeCount; ++i) {
            if (m_aMsrChanges[i].u32Msr == u32Msr) {
                m_aMsrChanges[i] = { u32Msr, bRead, bWrite, bSet };
                return Status::OK;
            }
        }
        if (m_u32MsrChangeCount >= MSR_CHANGE_QUEUE_SIZE) return Status::OUT_OF_MEMORY;
        m_aMsrChanges[m_u32MsrChangeCount++] = { u32Msr, bRead, bWrite, bSet };
        return Status::OK;
    }

    bool    m_bHasNpt   = false;
    bool    m_bHasNrips = false;
    volatile u32 m_u32ExceptionBitmap = 0;
    LpDirtyFlags m_oExBmpDirty;
    volatile u32 m_u32InterceptOnMask = 0;
    LpDirtyFlags m_oIntDirty;
    addr::CachedAddrWidth m_oAddrWidth = {};
    NptSlat              m_oNpt;
    filter::CpuidFilter  m_oCpuid;
    hook::HookManager    m_oHooks;
    spoof::Shapeshift    m_oShape;

    KSPIN_LOCK m_oMsrQueueLock = {};
    static constexpr u32 MSR_CHANGE_QUEUE_SIZE = 16;
    struct MsrChange { u32 u32Msr; bool bRead; bool bWrite; bool bSet; };
    MsrChange   m_aMsrChanges[MSR_CHANGE_QUEUE_SIZE] = {};  // guarded by m_oMsrQueueLock
    u32         m_u32MsrChangeCount = 0;                     // guarded by m_oMsrQueueLock
    LpDirtyFlags m_oMsrDirty;

    KSPIN_LOCK m_oCpuidLock = {};
    static constexpr u32 CPUID_OVERRIDE_MAX = 16;
    CpuidOverride m_aCpuidOverrides[CPUID_OVERRIDE_MAX] = {};  // guarded by m_oCpuidLock
    u32           m_u32CpuidOverrideCount = 0;

    static constexpr u32 IO_CHANGE_QUEUE_SIZE = 16;
    struct IoChange { u16 u16Port; bool bSet; };
    IoChange     m_aIoChanges[IO_CHANGE_QUEUE_SIZE] = {};
    KSPIN_LOCK   m_oIoQueueLock = {};
    u32          m_u32IoChangeCount = 0;  // guarded by m_oIoQueueLock
    LpDirtyFlags m_oIoDirty;

    bool         m_bSyscallHookActive = false;
    LpDirtyFlags m_oSyscallHookDirty;
};

// -----------------------------------------------------------------------
// SVM exit handler body - called from Handle_Svm_Exit below, which owns the
// IRQL raise/lower so every early return is covered.
// -----------------------------------------------------------------------
static bool Handle_Svm_Exit_Body(SvmState* pState) {
    Vmcb& rVmcb = *pState->pVmcb;
    const u64 u64Code = rVmcb.oControl.u64ExitCode;

    // Snapshot guest registers into Vcpu for IOCTL_GET_TRAP_FRAME.
    if (pState->pVcpu) {
        auto& v = *pState->pVcpu;
        v.u64LastRax = rVmcb.oSave.u64Rax;     v.u64LastRcx = pState->aGuestGprs[1];
        v.u64LastRdx = pState->aGuestGprs[2];   v.u64LastRbx = pState->aGuestGprs[3];
        v.u64LastRsp = rVmcb.oSave.u64Rsp;      v.u64LastRbp = pState->aGuestGprs[5];
        v.u64LastRsi = pState->aGuestGprs[6];    v.u64LastRdi = pState->aGuestGprs[7];
        v.u64LastR8  = pState->aGuestGprs[8];    v.u64LastR9  = pState->aGuestGprs[9];
        v.u64LastR10 = pState->aGuestGprs[10];   v.u64LastR11 = pState->aGuestGprs[11];
        v.u64LastR12 = pState->aGuestGprs[12];   v.u64LastR13 = pState->aGuestGprs[13];
        v.u64LastR14 = pState->aGuestGprs[14];   v.u64LastR15 = pState->aGuestGprs[15];
        v.u64LastRip = rVmcb.oSave.u64Rip;      v.u64LastRflags = rVmcb.oSave.u64Rflags;
        v.u16LastCs  = rVmcb.oSave.oCs.u16Selector;
        v.u16LastSs  = rVmcb.oSave.oSs.u16Selector;
        v.u16LastDs  = rVmcb.oSave.oDs.u16Selector;
        v.u16LastEs  = rVmcb.oSave.oEs.u16Selector;
        v.u16LastFs  = rVmcb.oSave.oFs.u16Selector;
        v.u16LastGs  = rVmcb.oSave.oGs.u16Selector;
        v.u64LastCr3 = rVmcb.oSave.u64Cr3;
        v.u64LastDr7 = rVmcb.oSave.u64Dr7;
        v.u64LastDr6 = rVmcb.oSave.u64Dr6;
        v.u64LastDr0 = __readdr(0); v.u64LastDr1 = __readdr(1);
        v.u64LastDr2 = __readdr(2); v.u64LastDr3 = __readdr(3);
        v.u64LastDebugCtl = rVmcb.oSave.u64DbgCtl;
        v.u64LastGsBase   = rVmcb.oSave.oGs.u64Base;
        v.u64LastFsBase   = rVmcb.oSave.oFs.u64Base;
    }

    // IRQL is raised by Handle_Svm_Exit(), which also restores it on every
    // return path - including the early returns below. Raising it here and
    // lowering it only at the bottom left the guest resuming with the host LP
    // at DISPATCH_LEVEL on every early return.

    // Debugger halt-check: spin while Break_All() is active, executing
    // dispatched tasks. Mirror of the VMX halt-check pattern.
    //
    // Pulled into a lambda (see VMX's equivalent block for the full
    // explanation) so the single-step completion handler below can
    // re-enter the same spin after re-arming u32Halted, instead of
    // returning through Handle_Svm_Exit and letting the guest run past
    // the stepped instruction before the next natural VM-exit notices
    // the flag.
    debug::LpDebugState* pDbg = pState->pVcpu
        ? debug::Debug_Ctrl().Get_State(pState->pVcpu->u32Index)
        : nullptr;

    auto Spin_While_Halted = [&]() {
        while (pDbg->u32Halted) {
            auto* pTask = debug::Debug_Ctrl().Check_Task(pState->pVcpu->u32Index);
            if (pTask) {
                switch (pTask->eTask) {
                case debug::HaltedTask::SET_EXCEPTION_BITMAP:
                    pState->pBackend->Set_Exception_Bitmap(static_cast<u32>(pTask->u64Param));
                    break;
                case debug::HaltedTask::INVALIDATE_EPT:
                    // clearing the NP clean bit alone
                    // does not flush cached NPT translations - it only
                    // tells the CPU the control area changed. The actual
                    // AMD mechanism is TLB_CONTROL: 1 = flush this ASID's
                    // TLB (including NPT-walk caches) on the next VMRUN.
                    rVmcb.oControl.u32TlbControl = 1;
                    rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 4);
                    break;
                case debug::HaltedTask::SINGLE_STEP: {
                    // Arm TF and release this LP for exactly one guest
                    // instruction; the #DB case above catches the trap and
                    // re-halts. Force the DB intercept on for the duration
                    // if it wasn't already there - through Set_Exception_
                    // Bitmap, not a direct VMCB poke, so the dirty-flag
                    // commit further down this function (gated on
                    // m_oExBmpDirty) applies it before VMRUN instead of a
                    // stale m_u32ExceptionBitmap overwriting it.
                    rVmcb.oSave.u64Rflags |= (1ull << 8);
                    const u32 u32Bitmap = pState->pBackend->Get_Exception_Bitmap();
                    pState->pVcpu->bSingleStepDbWasEnabled =
                        (u32Bitmap & (1u << 1)) != 0;
                    if (!pState->pVcpu->bSingleStepDbWasEnabled)
                        pState->pBackend->Set_Exception_Bitmap(u32Bitmap | (1u << 1));
                    pState->pVcpu->bSingleStepPending = true;
                    debug::Debug_Ctrl().Continue_One(pState->pVcpu->u32Index);
                    break;
                }
                default:
                    break;
                }
                debug::Debug_Ctrl().Complete_Task(pState->pVcpu->u32Index);
            }
            // see VMX's equivalent block for
            // the full explanation: self-resume if the control
            // processor never calls IOCTL_DEBUG_CONTINUE.
            if (KeQueryInterruptTime() - pDbg->u64HaltStartTick > debug::HALT_TIMEOUT_100NS) {
                ANIMUS_WARN("[LP %u] debugger halt timed out; self-resuming",
                            pState->pVcpu->u32Index);
                debug::Debug_Ctrl().Continue_One(pState->pVcpu->u32Index);
                break;
            }
            _mm_pause();
        }
    };

    if (pDbg && pDbg->u32Halted)
        Spin_While_Halted();

    const bool bResume = [&]() -> bool {
    switch (u64Code) {

    case VMEXIT_CPUID: {
        const u32 u32Leaf    = static_cast<u32>(rVmcb.oSave.u64Rax);
        const u32 u32Subleaf = static_cast<u32>(pState->aGuestGprs[1]);
        int regs[4] = {};
        __cpuidex(regs, static_cast<int>(u32Leaf), static_cast<int>(u32Subleaf));

        if (pState->pVcpu)
            spoof::Timing_Jitter().Handle_Cpuid(pState->pVcpu->oJitterState);

        // Process finder - see VMX's CPUID handler for the full explanation.
        process::Process_Track().Observe_Current(rVmcb.oSave.u64Cr3);

        // Optional evade (bypass): when an armed bypass target issues its
        // caller-configured activation leaf, arm the caller-registered fake
        // identity through the backend override list (PID-scoped via the
        // process finder) - the machine-identity trick the caller opted into.
        u64 u64ArmPid = 0;
        if (evade::Evade().Should_Arm(u32Leaf, rVmcb.oSave.u64Cr3, &u64ArmPid)) {
            const animus::evade::EvadeConfig& rEvadeCfg = evade::Evade().Get_Config();
            IVirtualization::CpuidOverride oOv = {};
            oOv.u32Leaf       = rEvadeCfg.u32FakeLeaf;
            oOv.u32Subleaf   = rEvadeCfg.u32FakeSubleaf;
            oOv.u32Eax        = rEvadeCfg.u32FakeEax;
            oOv.u32Ebx        = rEvadeCfg.u32FakeEbx;
            oOv.u32Ecx        = rEvadeCfg.u32FakeEcx;
            oOv.u32Edx        = rEvadeCfg.u32FakeEdx;
            oOv.u32Mask       = rEvadeCfg.u32FakeMask;
            oOv.u64TargetPid = u64ArmPid;
            pState->pBackend->Add_Cpuid_Override(oOv);
            evade::Evade().Record_Arm();
        }

        // Optional SMBIOS/WMI identity layer: see VMX's CPUID handler.
        u64 u64SmbiosPid = 0;
        if (spoof::SmbiosWmi().Should_Arm(u32Leaf, rVmcb.oSave.u64Cr3, &u64SmbiosPid))
            (void)spoof::SmbiosWmi().Arm_Hardware_Identity(rVmcb.oSave.u64Cr3, u64SmbiosPid);

        filter::CpuidResult oCr = {
            static_cast<u32>(regs[0]), static_cast<u32>(regs[1]),
            static_cast<u32>(regs[2]), static_cast<u32>(regs[3])
        };
        // Debuggee transparency - see VMX's CPUID handler for the full
        // explanation: the full hypervisor-reserved leaf range takes
        // priority over the normal per-leaf filter chain when enabled.
        bool bHvRangeHandled = pState->pShapeshift &&
            pState->pShapeshift->Handle_Hv_Leaf_Range(u32Leaf, oCr);
        if (!bHvRangeHandled && pState->pCpuidFilter)
            pState->pCpuidFilter->Apply(u32Leaf, u32Subleaf, oCr, rVmcb.oSave.u64Cr3);

        rVmcb.oSave.u64Rax    = oCr.u32Eax;
        pState->aGuestGprs[3]  = oCr.u32Ebx;
        pState->aGuestGprs[1]  = oCr.u32Ecx;
        pState->aGuestGprs[2]  = oCr.u32Edx;
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_MSR: {
        const bool bWrite = !!(rVmcb.oControl.u64ExitInfo1);
        const u32 u32Ecx  = static_cast<u32>(pState->aGuestGprs[1]);
        // Range validation: MSRs outside known ranges -> #GP(0).
        if (u32Ecx > 0x00001FFF && u32Ecx < 0xC0000000) {
            event::Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        if (u32Ecx > 0xC0001FFF && u32Ecx < 0xC0010000) {
            event::Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        if (bWrite) {
            u64 u64Val = (rVmcb.oSave.u64Rax & 0xFFFFFFFF) |
                         (pState->aGuestGprs[2] << 32);
            // Canonicality check for address-valued MSRs (width-aware).
            if (u32Ecx == x86::IA32_LSTAR || u32Ecx == x86::IA32_CSTAR ||
                u32Ecx == x86::IA32_FS_BASE || u32Ecx == x86::IA32_GS_BASE ||
                u32Ecx == x86::IA32_KERNEL_GS_BASE ||
                u32Ecx == x86::IA32_SYSENTER_EIP || u32Ecx == x86::IA32_SYSENTER_ESP) {
                if (!pState->pBackend->m_oAddrWidth.Is_Canonical(u64Val)) {
                    event::Svm_Inject_Gp(rVmcb.oControl, 0);
                    return true;
                }
            }
            if (u32Ecx == x86::IA32_EFER) {
                if (!(u64Val & x86::EFER_SVME)) {
                    event::Svm_Inject_Gp(rVmcb.oControl, 0);
                    return true;
                }
                u64Val |= x86::EFER_SVME;
                // Guest's intended view, LMA preserved from the current
                // guest EFER. SCE is recorded as the guest wrote it so a
                // guest RDMSR of EFER cannot see the syscall hook.
                pState->pVcpu->u64GuestEferShadow =
                    (u64Val & ~x86::EFER_LMA) |
                    (rVmcb.oSave.u64Efer & x86::EFER_LMA);
                // Keep SCE forced off while the syscall hook is active -
                // same reason SVME is forced on just above: the guest's
                // own EFER write must not silently disable our hook.
                if (pState->pBackend->Is_Syscall_Hook_Active())
                    u64Val &= ~x86::EFER_SCE;
                rVmcb.oSave.u64Efer = u64Val;
            } else if (u32Ecx == x86::MSR_VM_CR || u32Ecx == x86::MSR_VM_HSAVE_PA) {
                event::Svm_Inject_Gp(rVmcb.oControl, 0);
                return true;
            } else if (u32Ecx == x86::IA32_SYSENTER_CS) {
                rVmcb.oSave.u64SysenterCs = u64Val;
            } else if (u32Ecx == x86::IA32_SYSENTER_ESP) {
                rVmcb.oSave.u64SysenterEsp = u64Val;
            } else if (u32Ecx == x86::IA32_SYSENTER_EIP) {
                rVmcb.oSave.u64SysenterEip = u64Val;
            } else if (u32Ecx == x86::IA32_FS_BASE) {
                rVmcb.oSave.oFs.u64Base = u64Val;
            } else if (u32Ecx == x86::IA32_GS_BASE) {
                rVmcb.oSave.oGs.u64Base = u64Val;
            } else if (u32Ecx == x86::IA32_KERNEL_GS_BASE) {
                rVmcb.oSave.u64KernGsBase = u64Val;
            } else if (u32Ecx == x86::IA32_LSTAR) {
                rVmcb.oSave.u64Lstar = u64Val;
            } else if (u32Ecx == x86::IA32_STAR) {
                rVmcb.oSave.u64Star = u64Val;
            } else {
                cpu::Write_Msr(u32Ecx, u64Val);
            }
        } else {
            // VMCB save-area redirection: after VMEXIT the hardware MSRs
            // hold host values; the guest's values are in the VMCB.
            u64 u64Val;
            if (u32Ecx == x86::IA32_EFER)
                // Report the guest's intended EFER (SVME stripped), not
                // the hooked VMCB value.
                u64Val = pState->pVcpu->u64GuestEferShadow & ~x86::EFER_SVME;
            else if (u32Ecx == x86::IA32_SYSENTER_CS)
                u64Val = rVmcb.oSave.u64SysenterCs;
            else if (u32Ecx == x86::IA32_SYSENTER_ESP)
                u64Val = rVmcb.oSave.u64SysenterEsp;
            else if (u32Ecx == x86::IA32_SYSENTER_EIP)
                u64Val = rVmcb.oSave.u64SysenterEip;
            else if (u32Ecx == x86::IA32_FS_BASE)
                u64Val = rVmcb.oSave.oFs.u64Base;
            else if (u32Ecx == x86::IA32_GS_BASE)
                u64Val = rVmcb.oSave.oGs.u64Base;
            else if (u32Ecx == x86::IA32_KERNEL_GS_BASE)
                u64Val = rVmcb.oSave.u64KernGsBase;
            else if (u32Ecx == x86::IA32_LSTAR)
                u64Val = rVmcb.oSave.u64Lstar;
            else if (u32Ecx == x86::IA32_STAR)
                u64Val = rVmcb.oSave.u64Star;
            else
                u64Val = cpu::Read_Msr(u32Ecx);
            rVmcb.oSave.u64Rax   = u64Val & 0xFFFFFFFF;
            pState->aGuestGprs[2] = u64Val >> 32;
        }
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_VMMCALL: {
        const u64 u64Key = pState->aGuestGprs[1];  // RCX
        if (u64Key == hcall::HYPERCALL_KEY) {
            // Reject from non-ring-0: VMMCALL exits unconditionally regardless
            // of CPL, so any user-mode process could issue one.
            if (((rVmcb.oSave.oCs.u16Attrib >> 5) & 3) != 0) {
                event::Svm_Inject_Ud(rVmcb.oControl);
                Advance_Rip(rVmcb.oControl, rVmcb.oSave);
                return true;
            }
            hcall::HypercallContext oHc = {};
            oHc.u64Key    = u64Key;
            oHc.u64Code   = pState->aGuestGprs[2];  // RDX
            oHc.u64Param1 = pState->aGuestGprs[8];  // R8
            oHc.u64Param2 = pState->aGuestGprs[9];  // R9
            bool bTeardown = false;
            const u64 u64Result = hcall::Dispatch(oHc, bTeardown,
                pState->pVcpu ? pState->pVcpu->pSlat : nullptr,
                pState->pHookManager);
            if (bTeardown) {
                Advance_Rip(rVmcb.oControl, rVmcb.oSave);
                pState->u64GuestRip    = rVmcb.oSave.u64Rip;
                pState->u64GuestRsp    = rVmcb.oSave.u64Rsp;
                pState->u64GuestRflags = rVmcb.oSave.u64Rflags;
                u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
                cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
                pState->u64ExitVm = 1;
                return false;
            }
            rVmcb.oSave.u64Rax = u64Result;  // RAX = result
            Advance_Rip(rVmcb.oControl, rVmcb.oSave);
            return true;
        }
        // Unrecognised key -> legacy teardown path.
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        pState->u64GuestRip    = rVmcb.oSave.u64Rip;
        pState->u64GuestRsp    = rVmcb.oSave.u64Rsp;
        pState->u64GuestRflags = rVmcb.oSave.u64Rflags;
        u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
        cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
        pState->u64ExitVm = 1;
        return false;
    }

    case VMEXIT_VMRUN:
    case VMEXIT_VMLOAD:
    case VMEXIT_VMSAVE:
    case VMEXIT_STGI:
    case VMEXIT_CLGI:
        // Guest attempted SVM instructions - since we hide SVM from the
        // guest (Shapeshift clears CPUID.8000_0001:ECX[2]), inject #UD.
        event::Svm_Inject_Ud(rVmcb.oControl);
        return true;

    case VMEXIT_SHUTDOWN:
        ANIMUS_ERR("SVM triple fault (SHUTDOWN)");
        pState->u64GuestRip    = rVmcb.oSave.u64Rip;
        pState->u64GuestRsp    = rVmcb.oSave.u64Rsp;
        pState->u64GuestRflags = rVmcb.oSave.u64Rflags;
        {
            u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
            cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
        }
        pState->u64ExitVm = 1;
        return false;

    case VMEXIT_INTR:
        return true;

    case VMEXIT_NMI:
        // Re-inject the NMI into the guest so the guest's NMI handler
        // runs on the next VMRUN (AMD APM: inject via u64EventInject).
        event::Svm_Inject(rVmcb.oControl, event::VECTOR_NMI, event::EVENT_NMI);
        return true;

    case VMEXIT_NPF: {
        if (pState->pHookManager) {
            hook::ViolationInfo oVi = {};
            oVi.paFault  = static_cast<Paddr>(rVmcb.oControl.u64ExitInfo2);
            oVi.u64Rip   = rVmcb.oSave.u64Rip;
            oVi.bWrite   = !!(rVmcb.oControl.u64ExitInfo1 & (1ull << 1));
            oVi.bExecute = !!(rVmcb.oControl.u64ExitInfo1 & (1ull << 4));
            oVi.bRead    = !oVi.bWrite && !oVi.bExecute;
            // CS.RPL == CPL on x86-64, always. AMD has no hardware
            // mode-based execute split (see ISlat::Has_Mode_Based_Execute),
            // so HookKind::MBEC_* must decide allow/deny from this in
            // software on every execute fault rather than trusting the
            // NPT entry to already reflect the right answer for this CPL.
            oVi.bUserMode = (rVmcb.oSave.oCs.u16Selector & 0x3) == 3;

            if (pState->pHookManager->Handle_Violation(oVi, *pState->pVcpu)) {
                // ACTION_DENY: hook.cpp has no VMCB to inject into, so it
                // only raised the request (4).
                if (pState->pVcpu->bPendingGpInject) {
                    pState->pVcpu->bPendingGpInject = false;
                    event::Svm_Inject_Gp(rVmcb.oControl, 0);
                }
                // Only arm the TF/#DB single-step restore when a restore
                // is actually pending - see VMX's equivalent comment.
                if (pState->pVcpu->u32MtfPending != ~0u) {
                    rVmcb.oSave.u64Rflags |= (1ull << 8);
                    rVmcb.oControl.u32InterceptExceptions |= (1u << 1);
                }
                return true;
            }
        }

        ANIMUS_ERR("NPF at GPA 0x%llx (info1=0x%llx)",
            rVmcb.oControl.u64ExitInfo2,
            rVmcb.oControl.u64ExitInfo1);
        pState->u64GuestRip    = rVmcb.oSave.u64Rip;
        pState->u64GuestRsp    = rVmcb.oSave.u64Rsp;
        pState->u64GuestRflags = rVmcb.oSave.u64Rflags;
        {
            u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
            cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
        }
        pState->u64ExitVm = 1;
        return false;
    }

    case (VMEXIT_EXCP_BASE + 1): {
        // IOCTL_SINGLE_STEP / GDB 's': this is our own TF trap, not the
        // guest's - checked first and returned early, same as VMX's
        // equivalent block, rather than folded into bOurs below (that path
        // unconditionally clears the DB intercept, which would be wrong
        // here if a hw breakpoint also needs it kept armed).
        if (pState->pVcpu && pState->pVcpu->bSingleStepPending) {
            pState->pVcpu->bSingleStepPending = false;
            rVmcb.oSave.u64Rflags &= ~(1ull << 8);
            if (!pState->pVcpu->bSingleStepDbWasEnabled) {
                const u32 u32Bitmap = pState->pBackend->Get_Exception_Bitmap();
                pState->pBackend->Set_Exception_Bitmap(u32Bitmap & ~(1u << 1));
            }
            if (pDbg) {
                pDbg->u64HaltStartTick = KeQueryInterruptTime();
                InterlockedExchange(reinterpret_cast<volatile long*>(
                    const_cast<volatile u32*>(&pDbg->u32Halted)), 1);
                debug::Debug_Ctrl().Report_Stop(pState->pVcpu->u32Index,
                                                 debug::StopReason::SINGLE_STEP,
                                                 rVmcb.oSave.u64Rip, rVmcb.oSave.u64Cr3);
                Spin_While_Halted();
            }
            return true;
        }

        bool bOurs = false;

        // IDT guard: a write to a protected IDT page granted RWX and forced
        // TF; repair the snapshot / re-capture here. SVM has no descriptor-
        // table trampoline in this build, so this is page protection only.
        if (pState->pVcpu && idt::Idt_Guard().Is_Enabled()) {
            bOurs = idt::Idt_Guard().On_Mtf_Complete(
                rVmcb.oSave.oIdtr.u64Base,
                static_cast<u16>(rVmcb.oSave.oIdtr.u32Limit),
                rVmcb.oSave.u64Cr3);
        }

        // Restore a shadow/W^X page before the after-scrub path can return:
        // both states are independent.
        if (pState->pHookManager &&
            pState->pHookManager->Handle_Mtf_Restore(*pState->pVcpu))
            bOurs = true;

        // Debuggee transparency: a #DB raised because the EFER.SCE hook
        // emulated the SYSCALL and forced RFLAGS.TF on the emulated SYSRET
        // (the syscall-after-scrub return path) lands here. If a scrub was
        // armed for this thread, run it and clear the trap.
        const u64 u64Tid = reinterpret_cast<u64>(PsGetCurrentThreadId());
        if (pState->pVcpu &&
            emulate::After_Scrub().Should_Scrub(*pState->pVcpu, u64Tid)) {
            (void)emulate::After_Scrub().Scrub(*pState->pVcpu);
            bOurs = true;
        }

        // Conditional hardware breakpoints - see VMX's equivalent block
        // for the full explanation. A DR0-3 match reports its slot in
        // DR6 bits 0-3; suppress (claim as ours, consumed, never
        // delivered) only when every matched slot with a condition
        // evaluates false. An unconditioned match, or a parse failure,
        // is NOT ours to consume - it must still reach the guest below.
        u64 u64Dr6ForBp = __readdr(6);
        if (pState->pVcpu && (u64Dr6ForBp & 0xFull)) {
            // Snapshot the breakpoint table under its lock: an IOCTL thread
            // at PASSIVE_LEVEL can rewrite bEnabled/bHasCondition/acCondition
            // at any moment, and Evaluate() must not run while holding a
            // spinlock. (Same fix as VMX; see the longer comment there.)
            Vcpu::HwBreakpoint aHwBpSnapshot[4];
            KeAcquireSpinLockAtDpcLevel(&pState->pVcpu->oHwBpLock);
            RtlCopyMemory(aHwBpSnapshot, pState->pVcpu->aHwBp,
                          sizeof(aHwBpSnapshot));
            KeReleaseSpinLockFromDpcLevel(&pState->pVcpu->oHwBpLock);

            bool bAnyUnsuppressed = false;
            bool bAnyMatchedEnabled = false;
            for (u32 s = 0; s < 4; ++s) {
                if (!(u64Dr6ForBp & (1ull << s))) continue;
                const auto& bp = aHwBpSnapshot[s];
                if (!bp.bEnabled) continue;
                bAnyMatchedEnabled = true;
                if (!bp.bHasCondition) { bAnyUnsuppressed = true; continue; }

                // RAX is auto-saved by VMRUN into the VMCB save area, not
                // SvmState::aGuestGprs (see Read_Cr_Dr_Gpr above) - same
                // special-case every other GPR access in this file uses.
                script::ExprVar aVars[script::ANIMUS_EXPR_REG_COUNT];
                script::Fill_Register_Vars(aVars,
                    rVmcb.oSave.u64Rax,      pState->aGuestGprs[3],
                    pState->aGuestGprs[1],   pState->aGuestGprs[2],
                    pState->aGuestGprs[6],   pState->aGuestGprs[7],
                    pState->aGuestGprs[5],   rVmcb.oSave.u64Rsp,
                    pState->aGuestGprs[8],   pState->aGuestGprs[9],
                    pState->aGuestGprs[10],  pState->aGuestGprs[11],
                    pState->aGuestGprs[12],  pState->aGuestGprs[13],
                    pState->aGuestGprs[14],  pState->aGuestGprs[15],
                    rVmcb.oSave.u64Rip, rVmcb.oSave.u64Rflags);
                const auto oCondRes = script::Evaluate(
                    bp.acCondition, aVars, script::ANIMUS_EXPR_REG_COUNT);
                if (!oCondRes.bValid || oCondRes.u64Value != 0)
                    bAnyUnsuppressed = true;
            }
            if (bAnyMatchedEnabled && !bAnyUnsuppressed) {
                __writedr(6, u64Dr6ForBp & ~0xFull);
                bOurs = true;
            }
        }

        // Only disarm TF/#DB interception when this trap was produced by one
        // of our own single-step mechanisms; a debugger-owned #DB intercept
        // must survive.
        if (bOurs) {
            rVmcb.oSave.u64Rflags &= ~(1ull << 8);
            rVmcb.oControl.u32InterceptExceptions &= ~(1u << 1);
        }
        // Unlike the other VM_DB consumers above, a suppressed conditional
        // breakpoint must not fall into the generic "not ours" path below
        // (there isn't one on this vendor - see the comment this replaces):
        // nothing re-injects here, so an unclaimed #DB would otherwise just
        // vanish instead of reaching the guest. Re-inject explicitly
        // whenever this #DB was real guest activity we are not consuming.
        if (!bOurs)
            event::Svm_Inject_Db(rVmcb.oControl);
        return true;
    }

    // #UD (vector 6). Previously unhandled here - any #UD intercept
    // (ours or anyone else's) fell to the default case below and tore
    // down the whole hypervisor, treating a guest's invalid-opcode fault
    // as a fatal unknown exit. Needed its own case regardless of the
    // syscall hook, which just adds the EFER.SCE-trapped-SYSCALL check
    // on top: peek the opcode at RIP before assuming a #UD intercept
    // while the hook is active is ours (see VMX's equivalent block for
    // the full explanation) - otherwise pass the #UD straight through.
    case (VMEXIT_EXCP_BASE + 6): {
        bool bHandled = false;
        if (pState->pBackend->Is_Syscall_Hook_Active()) {
            u8 au8Op[3] = {};
            const u64 u64CallerRip = rVmcb.oSave.u64Rip;
            if (mem::Peek_Guest_Opcode(rVmcb.oSave.u64Cr3, u64CallerRip,
                                       au8Op, 3) &&
                au8Op[0] == 0x0F && au8Op[1] == 0x05) {
                // Optional evade (bypass): a caller-configured bypass magic in
                // the guest's first syscall argument marks a bypass-eligible
                // event for an in-scope process. Captured before the emulation
                // overwrites RCX.
                const u64 u64MagicEvade = pState->aGuestGprs[1];
                const auto oRes = emulate::Emulate_Syscall(
                    u64CallerRip, 2, rVmcb.oSave.u64Rflags);
                const u64 u64SyscallNum = rVmcb.oSave.u64Rax;

                rVmcb.oSave.u64Rip    = oRes.u64Rip;
                rVmcb.oSave.u64Rflags = oRes.u64Rflags;
                pState->aGuestGprs[1]  = oRes.u64Rcx;   // RCX
                pState->aGuestGprs[11] = oRes.u64R11;   // R11
                rVmcb.oSave.oCs.u16Selector = oRes.oCs.u16Sel;
                rVmcb.oSave.oCs.u64Base     = oRes.oCs.u64Base;
                rVmcb.oSave.oCs.u32Limit    = oRes.oCs.u32Limit;
                rVmcb.oSave.oCs.u16Attrib   = oRes.oCs.u16Attr;
                rVmcb.oSave.oSs.u16Selector = oRes.oSs.u16Sel;
                rVmcb.oSave.oSs.u64Base     = oRes.oSs.u64Base;
                rVmcb.oSave.oSs.u32Limit    = oRes.oSs.u32Limit;
                rVmcb.oSave.oSs.u16Attrib   = oRes.oSs.u16Attr;
                rVmcb.oControl.u64VmcbCleanBits &= ~((1ull << 5) | (1ull << 8));

                emulate::Syscall_Log().Record({
                    u64SyscallNum,
                    u64CallerRip,
                    reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess())),
                    pState->pVcpu->u32Index,
                    0
                });

                // Optional evade (bypass): a caller-configured bypass magic in
                // the guest's first syscall argument marks a bypass-eligible
                // event for an in-scope process.
                u64 u64ArmPid = 0;
                if (evade::Evade().Should_Hijack(u64MagicEvade, rVmcb.oSave.u64Cr3, &u64ArmPid)) {
                    evade::Evade().Record_Hijack();
                }

                // After-scrub: a scrubbed syscall is now owed an output scrub
                // on the return path - the kernel will hand back through SYSRET,
                // which we emulate with RFLAGS.TF forced (below), and the
                // resulting #DB lands in the VMEXIT_EXCP_BASE + 1 case.
                const u64 u64Pid = reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess()));
                const u64 u64Tid = reinterpret_cast<u64>(PsGetCurrentThreadId());
                if (emulate::After_Scrub().Should_Arm(u64SyscallNum, u64Pid, u64Tid)) {
                    emulate::AfterScrubPending oPending;
                    oPending.bArmed      = true;
                    oPending.u64SyscallNum = u64SyscallNum;
                    oPending.u64OutPtr   = pState->aGuestGprs[2];  // RDX = caller output buffer
                    oPending.u64OutLen   = pState->aGuestGprs[8];  // R8  = caller output length
                    oPending.u64Arg0     = pState->aGuestGprs[10]; // R10 = syscall's own arg0
                    oPending.u64Cr3      = rVmcb.oSave.u64Cr3;
                    oPending.u64Pid      = u64Pid;
                    oPending.u64Tid      = u64Tid;
                    oPending.u32CoreId   = pState->pVcpu->u32Index;
                    emulate::After_Scrub().Arm(*pState->pVcpu, oPending);
                }
                bHandled = true;
            }
            if (au8Op[0] == 0x48 && au8Op[1] == 0x0F && au8Op[2] == 0x07) {
                // SYSRET (48 0F 07) with SCE forced off by the hook: the kernel's
                // return out of the emulated syscall. Emulate it with RFLAGS.TF
                // forced to 1 so the first user instruction raises #DB - that is
                // where the after-scrub scrub runs
                const u64 u64R11 = pState->aGuestGprs[11];
                const u64 u64Rcx = pState->aGuestGprs[1];
                const auto oRes = emulate::Emulate_Sysret(u64Rcx, u64R11, true);

                rVmcb.oSave.u64Rip    = oRes.u64Rip;
                rVmcb.oSave.u64Rflags = oRes.u64Rflags;
                rVmcb.oSave.oCs.u16Selector = oRes.oCs.u16Sel;
                rVmcb.oSave.oCs.u64Base     = oRes.oCs.u64Base;
                rVmcb.oSave.oCs.u32Limit    = oRes.oCs.u32Limit;
                rVmcb.oSave.oCs.u16Attrib   = oRes.oCs.u16Attr;
                rVmcb.oSave.oSs.u16Selector = oRes.oSs.u16Sel;
                rVmcb.oSave.oSs.u64Base     = oRes.oSs.u64Base;
                rVmcb.oSave.oSs.u32Limit    = oRes.oSs.u32Limit;
                rVmcb.oSave.oSs.u16Attrib   = oRes.oSs.u16Attr;
                rVmcb.oControl.u64VmcbCleanBits &= ~((1ull << 5) | (1ull << 8));
                bHandled = true;
            }
        }
        if (!bHandled)
            event::Svm_Inject_Ud(rVmcb.oControl);
        return true;
    }

    case VMEXIT_CR0_READ ... (VMEXIT_CR0_READ + 15): {
        const u32 u32Cr  = static_cast<u32>(u64Code - VMEXIT_CR0_READ);
        u64 u64Val = 0;
        // CR0 reads the software shadow (what the guest last wrote), not
        // the hardware-enforced value - see u64Cr0GuestView's comment.
        if (u32Cr == 0)      u64Val = pState->u64Cr0GuestView;
        else if (u32Cr == 2) u64Val = rVmcb.oSave.u64Cr2;
        else if (u32Cr == 3) u64Val = rVmcb.oSave.u64Cr3;
        else if (u32Cr == 4) u64Val = rVmcb.oSave.u64Cr4;
        if (pState->pShapeshift)
            pState->pShapeshift->Handle_Cr_Read(u32Cr, u64Val);
        const u32 u32Gpr = static_cast<u32>(rVmcb.oControl.u64ExitInfo1) & 0xF;
        Write_Cr_Dr_Gpr(u32Gpr, pState, rVmcb, u64Val);
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_CR0_WRITE ... (VMEXIT_CR0_WRITE + 15): {
        const u32 u32Cr  = static_cast<u32>(u64Code - VMEXIT_CR0_WRITE);
        const u32 u32Gpr = static_cast<u32>(rVmcb.oControl.u64ExitInfo1) & 0xF;
        u64 u64Val = Read_Cr_Dr_Gpr(u32Gpr, pState, rVmcb);
        u64 u64Real = u64Val;
        if (pState->pShapeshift)
            pState->pShapeshift->Handle_Cr_Write(u32Cr, u64Val, u64Real);
        if (u32Cr == 0) {
            // Parity with VMX's equivalent enforcement: force PE/NE/PG on
            // regardless of what Shapeshift
            // or the guest asked for. SVM has no guest/host mask to do
            // this natively, so without this floor a guest could clear
            // CR0.PG under us if Shapeshift is disabled or passes the
            // write through unmodified.
            u64Real |= (1ull << 0) | (1ull << 5) | (1ull << 31);
            rVmcb.oSave.u64Cr0 = u64Real;
            pState->u64Cr0GuestView = u64Val;   // what the guest asked for
        }
        else if (u32Cr == 2) rVmcb.oSave.u64Cr2 = u64Real;
        else if (u32Cr == 3) rVmcb.oSave.u64Cr3 = u64Real;
        else if (u32Cr == 4) rVmcb.oSave.u64Cr4 = u64Real;
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_DR0_READ ... (VMEXIT_DR0_READ + 15): {
        u32 u32Dr  = static_cast<u32>(u64Code - VMEXIT_DR0_READ);
        const u32 u32Gpr = static_cast<u32>(rVmcb.oControl.u64ExitInfo1) & 0xF;

        if (u32Dr == 4 || u32Dr == 5) {
            if (rVmcb.oSave.u64Cr4 & (1ull << 3)) {
                Svm_Inject_Ud(rVmcb.oControl);
                return true;
            }
            u32Dr = (u32Dr == 4) ? 6u : 7u;
        }

        u64 u64Dr7 = __readdr(7);
        if (u64Dr7 & (1ull << 13)) {
            u64Dr7 &= ~(1ull << 13);
            __writedr(7, u64Dr7);
            u64 u64Dr6 = __readdr(6);
            u64Dr6 |= (1ull << 13);
            __writedr(6, u64Dr6);
            Svm_Inject_Db(rVmcb.oControl);
            return true;
        }

        u64 u64Val = __readdr(u32Dr);
        if (pState->pShapeshift)
            pState->pShapeshift->Handle_Dr_Read(u32Dr, u64Val);
        Write_Cr_Dr_Gpr(u32Gpr, pState, rVmcb, u64Val);
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_DR0_WRITE ... (VMEXIT_DR0_WRITE + 15): {
        u32 u32Dr  = static_cast<u32>(u64Code - VMEXIT_DR0_WRITE);
        const u32 u32Gpr = static_cast<u32>(rVmcb.oControl.u64ExitInfo1) & 0xF;

        if (u32Dr == 4 || u32Dr == 5) {
            if (rVmcb.oSave.u64Cr4 & (1ull << 3)) {
                Svm_Inject_Ud(rVmcb.oControl);
                return true;
            }
            u32Dr = (u32Dr == 4) ? 6u : 7u;
        }

        u64 u64Dr7 = __readdr(7);
        if (u64Dr7 & (1ull << 13)) {
            u64Dr7 &= ~(1ull << 13);
            __writedr(7, u64Dr7);
            u64 u64Dr6 = __readdr(6);
            u64Dr6 |= (1ull << 13);
            __writedr(6, u64Dr6);
            Svm_Inject_Db(rVmcb.oControl);
            return true;
        }

        const u64 u64Val = Read_Cr_Dr_Gpr(u32Gpr, pState, rVmcb);
        if ((u32Dr == 6 || u32Dr == 7) && (u64Val >> 32)) {
            Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        if (pState->pShapeshift && pState->pShapeshift->Handle_Dr_Write(u32Dr, u64Val)) {
            // Shadow absorbed the write; don't touch the real DR.
        } else {
            __writedr(u32Dr, u64Val);
        }
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_IOIO: {
        const u64 u64Info = rVmcb.oControl.u64ExitInfo1;
        const u16 u16Port = static_cast<u16>(u64Info >> 16);
        const bool bIn    = !!(u64Info & 1);
        const bool bStr   = !!(u64Info & (1ull << 2));
        const bool bRep   = !!(u64Info & (1ull << 3));
        u32 u32Size = 0;
        if (u64Info & (1ull << 4)) u32Size = 1;
        else if (u64Info & (1ull << 5)) u32Size = 2;
        else if (u64Info & (1ull << 6)) u32Size = 4;

        if (bStr && u32Size) {
            const u32 u32Count = bRep ?
                static_cast<u32>(pState->aGuestGprs[1] & 0xFFFFFFFF) : 1;
            u64& ru64Ptr = bIn ? pState->aGuestGprs[7]   // RDI
                               : pState->aGuestGprs[6];  // RSI
            if (bIn) {
                if (u32Size == 1)      __inbytestring(u16Port, reinterpret_cast<u8*>(ru64Ptr), u32Count);
                else if (u32Size == 2) __inwordstring(u16Port, reinterpret_cast<u16*>(ru64Ptr), u32Count);
                else                   __indwordstring(u16Port, reinterpret_cast<unsigned long*>(ru64Ptr), u32Count);
            } else {
                if (u32Size == 1)      __outbytestring(u16Port, reinterpret_cast<u8*>(ru64Ptr), u32Count);
                else if (u32Size == 2) __outwordstring(u16Port, reinterpret_cast<u16*>(ru64Ptr), u32Count);
                else                   __outdwordstring(u16Port, reinterpret_cast<unsigned long*>(ru64Ptr), u32Count);
            }
            const u64 u64Delta = static_cast<u64>(u32Count) * u32Size;
            ru64Ptr += (rVmcb.oSave.u64Rflags & (1ull << 10)) ? -u64Delta : u64Delta;
            if (bRep)
                pState->aGuestGprs[1] = 0;  // RCX = 0
        } else if (u32Size) {
            if (bIn) {
                u32 u32Val = 0;
                if (u32Size == 1)      u32Val = __inbyte(u16Port);
                else if (u32Size == 2) u32Val = __inword(u16Port);
                else                   u32Val = __indword(u16Port);
                rVmcb.oSave.u64Rax = (rVmcb.oSave.u64Rax &
                    ~((1ull << (u32Size * 8)) - 1)) | u32Val;
            } else {
                const u32 u32Val = static_cast<u32>(rVmcb.oSave.u64Rax);
                if (u32Size == 1)      __outbyte(u16Port, static_cast<u8>(u32Val));
                else if (u32Size == 2) __outword(u16Port, static_cast<u16>(u32Val));
                else                   __outdword(u16Port, u32Val);
            }
        }

        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_HLT:
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;

    case VMEXIT_RDTSC: {
        u64 u64Tsc = __rdtsc();
        if (pState->pShapeshift)
            u64Tsc = pState->pShapeshift->Adjust_Tsc(u64Tsc);
        if (pState->pVcpu)
            spoof::Timing_Jitter().Handle_Rdtsc(pState->pVcpu->oJitterState, u64Tsc);
        rVmcb.oSave.u64Rax   = u64Tsc & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Tsc >> 32;
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_RDTSCP: {
        u32 u32Aux = 0;
        u64 u64Tsc = __rdtscp(&u32Aux);
        if (pState->pShapeshift)
            u64Tsc = pState->pShapeshift->Adjust_Tsc(u64Tsc);
        if (pState->pVcpu)
            spoof::Timing_Jitter().Handle_Rdtsc(pState->pVcpu->oJitterState, u64Tsc);
        rVmcb.oSave.u64Rax   = u64Tsc & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Tsc >> 32;
        pState->aGuestGprs[1] = u32Aux;
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_RDPMC: {
        const u32 u32Ecx = static_cast<u32>(pState->aGuestGprs[1]);
        u64 u64Val = __readpmc(u32Ecx);
        rVmcb.oSave.u64Rax   = u64Val & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Val >> 32;
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_INVD:
    case VMEXIT_WBINVD:
        __wbinvd();
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;

    case VMEXIT_INVLPG: {
        const u64 u64Addr = rVmcb.oControl.u64ExitInfo1;
        __invlpg(reinterpret_cast<void*>(u64Addr));
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    case VMEXIT_PAUSE:
        _mm_pause();
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;

    case VMEXIT_INVLPGA:
        // INVLPGA is an SVM instruction (invalidate TLB by ASID) - inject #UD
        // since we hide SVM from the guest.
        event::Svm_Inject_Ud(rVmcb.oControl);
        return true;

    case VMEXIT_SKINIT:
        // SKINIT is an AMD security instruction - inject #UD.
        event::Svm_Inject_Ud(rVmcb.oControl);
        return true;

    case VMEXIT_MONITOR:
    case VMEXIT_MWAIT:
    case VMEXIT_MWAIT_COND:
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;

    case VMEXIT_GDTR_READ ... VMEXIT_TR_READ:
    case VMEXIT_GDTR_WRITE ... VMEXIT_TR_WRITE:
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;

    case VMEXIT_XSETBV: {
        const u32 u32Ecx = static_cast<u32>(pState->aGuestGprs[1]);
        const u64 u64Val = (rVmcb.oSave.u64Rax & 0xFFFFFFFF) |
                           (pState->aGuestGprs[2] << 32);
        // CR4.OSXSAVE must be set for XSETBV to be valid.
        if (!(rVmcb.oSave.u64Cr4 & (1ull << 18))) {
            event::Svm_Inject_Ud(rVmcb.oControl);
            return true;
        }
        // CPL check: XSETBV is ring-0 only. CPL = CS.DPL in long mode.
        if (((rVmcb.oSave.oCs.u16Attrib >> 5) & 3) != 0) {
            event::Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        if (u32Ecx != 0) {
            event::Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        if (!(u64Val & 1)) {
            event::Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        if ((u64Val & 4) && !(u64Val & 2)) {
            event::Svm_Inject_Gp(rVmcb.oControl, 0);
            return true;
        }
        _xsetbv(u32Ecx, u64Val);
        Advance_Rip(rVmcb.oControl, rVmcb.oSave);
        return true;
    }

    default:
        ANIMUS_ERR("unhandled SVM exit 0x%llx - tearing down", u64Code);
        pState->u64GuestRip    = rVmcb.oSave.u64Rip;
        pState->u64GuestRsp    = rVmcb.oSave.u64Rsp;
        pState->u64GuestRflags = rVmcb.oSave.u64Rflags;
        {
            u64 u64Efer = cpu::Read_Msr(x86::IA32_EFER);
            cpu::Write_Msr(x86::IA32_EFER, u64Efer & ~x86::EFER_SVME);
        }
        pState->u64ExitVm = 1;
        return false;
    }
    }();

    // Optional exit trace ring: record this exit if armed.
    if (pState->pVcpu && trace::Exit_Trace().Is_Enabled())
        trace::Exit_Trace().Record_Svm(u64Code, rVmcb.oSave.u64Rip,
                                       rVmcb.oSave.u64Cr3);

    // Record exit statistics for this VCPU.
    {
        auto& rStats = pState->pVcpu->oExitStats;
        switch (u64Code) {
        case VMEXIT_CPUID:    rStats.Record(ExitReason::CPUID); break;
        case VMEXIT_MSR:      rStats.Record(ExitReason::RDMSR); break;
        case VMEXIT_VMMCALL:  rStats.Record(ExitReason::VMCALL); break;
        case VMEXIT_NPF:      rStats.Record(ExitReason::EPT_NPT_FAULT); break;
        case VMEXIT_INTR:     rStats.Record(ExitReason::EXTERNAL_INTERRUPT); break;
        case VMEXIT_NMI:      rStats.Record(ExitReason::NMI); break;
        case VMEXIT_IOIO:     rStats.Record(ExitReason::IO_INSTRUCTION); break;
        case VMEXIT_RDTSC:
        case VMEXIT_RDTSCP:   rStats.Record(ExitReason::RDTSC); break;
        case VMEXIT_XSETBV:   rStats.Record(ExitReason::XSETBV); break;
        case VMEXIT_CR0_READ ... (VMEXIT_CR0_READ + 15):
        case VMEXIT_CR0_WRITE ... (VMEXIT_CR0_WRITE + 15):
            rStats.Record(ExitReason::CR_ACCESS); break;
        case VMEXIT_DR0_READ ... (VMEXIT_DR0_READ + 15):
        case VMEXIT_DR0_WRITE ... (VMEXIT_DR0_WRITE + 15):
            rStats.Record(ExitReason::DR_ACCESS); break;
        case VMEXIT_MONITOR:  rStats.Record(ExitReason::MONITOR); break;
        case VMEXIT_MWAIT:
        case VMEXIT_MWAIT_COND: rStats.Record(ExitReason::MWAIT); break;
        case VMEXIT_GDTR_READ ... VMEXIT_TR_READ:
        case VMEXIT_GDTR_WRITE ... VMEXIT_TR_WRITE:
            rStats.Record(ExitReason::DESCRIPTOR_TABLE); break;
        default:              rStats.Record(ExitReason::UNKNOWN); break;
        }
    }

    // Debuggee transparency - see Is_Emulated_Instruction_Exit above.
    if (bResume && Is_Emulated_Instruction_Exit(u64Code)) {
        if (rVmcb.oSave.u64Rflags & (1ull << 8))   // TF
            Svm_Inject_Db(rVmcb.oControl);
    }

    // Multi-LP note (mirrors VMX): every toggle below carries one dirty bit
    // PER LP via LpDirtyFlags, not one shared bit - a single shared flag
    // would only ever be consumed by whichever LP happened to exit first,
    // leaving every other LP silently running the stale setting forever.
    if (pState->pBackend->m_oExBmpDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        rVmcb.oControl.u32InterceptExceptions = pState->pBackend->m_u32ExceptionBitmap;
        rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 0);
    }

    // Lazy intercept toggling: apply the current absolute on/off state for
    // the 9 controllable bits to VMCB intercepts. m_u32InterceptOnMask is a
    // sticky absolute mask (updated via Or/And-not in Set_Intercept), not a
    // transient delta queue, so replaying it on any LP is idempotent.
    if (pState->pBackend->m_oIntDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        const u32 u32OnMask = pState->pBackend->m_u32InterceptOnMask;
        static constexpr u32 kMap[] = {
            1u << 14,  // 0 RDTSC
            1u << 15,  // 1 RDPMC
            1u << 18,  // 2 CPUID
            1u << 24,  // 3 HLT
            1u << 25,  // 4 INVLPG
            1u << 27,  // 5 IO (IOIO_PROT)
            1u << 28,  // 6 MSR (MSR_PROT)
            1u << 23,  // 7 PAUSE
            0,         // 8 DR - via DR read/write masks below
        };
        for (u32 i = 0; i <= 7; ++i) {
            if (u32OnMask & (1u << i))
                rVmcb.oControl.u32Intercept1 |= kMap[i];
            else
                rVmcb.oControl.u32Intercept1 &= ~kMap[i];
        }
        if (u32OnMask & (1u << 8)) {
            rVmcb.oControl.u16InterceptDrRead  = 0xFFFF;
            rVmcb.oControl.u16InterceptDrWrite = 0xFFFF;
        } else {
            rVmcb.oControl.u16InterceptDrRead  = 0;
            rVmcb.oControl.u16InterceptDrWrite = 0;
        }
        rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 0);
    }

    // Lazy MSR bitmap update. m_aMsrChanges is a persistent, deduplicated
    // table (Set/Clear_Msr_Intercept upsert their MSR's entry in place) -
    // never drained to empty - so every LP replays the WHOLE table into its
    // own private MSR bitmap copy on its own next exit (// see VMX's equivalent block for the full race explanation).
    if (pState->pBackend->m_oMsrDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        SvmBackend::MsrChange aLocalChanges[SvmBackend::MSR_CHANGE_QUEUE_SIZE];
        u32 u32Count = 0;
        KeAcquireSpinLockAtDpcLevel(&pState->pBackend->m_oMsrQueueLock);
        u32Count = pState->pBackend->m_u32MsrChangeCount;
        for (u32 i = 0; i < u32Count; ++i)
            aLocalChanges[i] = pState->pBackend->m_aMsrChanges[i];
        KeReleaseSpinLockFromDpcLevel(&pState->pBackend->m_oMsrQueueLock);

        for (u32 i = 0; i < u32Count; ++i) {
            const auto& c = aLocalChanges[i];
            if (c.bSet)
                filter::MsrFilter::Set_Svm_Intercept(pState->pMsrpm, c.u32Msr, c.bRead, c.bWrite);
            else
                filter::MsrFilter::Clear_Svm_Intercept(pState->pMsrpm, c.u32Msr, c.bRead, c.bWrite);
        }
    }

    // Lazy I/O port bitmap (IOPM) update. m_aIoChanges is a persistent,
    // deduplicated table (see the MSR comment above) replayed in full by
    // every LP. IOPM covers all 64K ports as a flat bitmap, 1 bit per port.
    if (pState->pBackend->m_oIoDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        SvmBackend::IoChange aLocalChanges[SvmBackend::IO_CHANGE_QUEUE_SIZE];
        u32 u32Count = 0;
        KeAcquireSpinLockAtDpcLevel(&pState->pBackend->m_oIoQueueLock);
        u32Count = pState->pBackend->m_u32IoChangeCount;
        for (u32 i = 0; i < u32Count; ++i)
            aLocalChanges[i] = pState->pBackend->m_aIoChanges[i];
        KeReleaseSpinLockFromDpcLevel(&pState->pBackend->m_oIoQueueLock);

        auto* pIopm = static_cast<u8*>(pState->pIopm);
        for (u32 i = 0; i < u32Count; ++i) {
            const auto& c = aLocalChanges[i];
            if (c.bSet)
                pIopm[c.u16Port / 8] |= static_cast<u8>(1u << (c.u16Port % 8));
            else
                pIopm[c.u16Port / 8] &= static_cast<u8>(~(1u << (c.u16Port % 8)));
        }
        rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 1);   // IOPM clean bit
    }

    // Lazy EFER.SCE syscall-hook toggle - see VMX's equivalent block for
    // the full explanation. Preserves every other EFER bit (SVME must
    // always stay set on SVM; LMA/LME/NXE are the guest's own).
    if (pState->pBackend->m_oSyscallHookDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        if (pState->pBackend->Is_Syscall_Hook_Active())
            rVmcb.oSave.u64Efer &= ~x86::EFER_SCE;
        else
            rVmcb.oSave.u64Efer |= x86::EFER_SCE;
        rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 5);   // CR0/CR3/CR4/EFER clean bit
    }

    // Lazy DR update: apply hardware breakpoint changes to guest DR0-3/DR7.
    // (same fix as VMX - see its equivalent block for the
    // full explanation): moved from a shared backend-level array to this
    // VCPU's own Vcpu::aHwBp, and now actually programs DR0-3 (previously
    // only DR7 was ever written; the breakpoint addresses never reached
    // hardware). The VMCB does not virtualize DR0-3 any more than the
    // VMCS does, so __writedr targets them directly.
    bool bDrDirtied = false;
    if (pState->pVcpu->u32DrDirty) {
        KeAcquireSpinLockAtDpcLevel(&pState->pVcpu->oHwBpLock);
        Vcpu::HwBreakpoint aLocalBp[4];
        for (u32 s = 0; s < 4; ++s)
            aLocalBp[s] = pState->pVcpu->aHwBp[s];
        pState->pVcpu->u32DrDirty = 0;
        KeReleaseSpinLockFromDpcLevel(&pState->pVcpu->oHwBpLock);

        u64 u64Dr7 = rVmcb.oSave.u64Dr7;
        u64Dr7 &= ~0x000000FFull;
        for (u32 s = 0; s < 4; ++s) {
            const auto& bp = aLocalBp[s];
            if (bp.bEnabled) {
                __writedr(s, bp.u64Address);
                u64Dr7 |= (1ull << (s * 2));
                const u32 u32CondShift = 16 + s * 4;
                const u32 u32LenShift  = 18 + s * 4;
                u64Dr7 &= ~(0xFull << (16 + s * 4));
                u64Dr7 |= (static_cast<u64>(bp.u32Condition) << u32CondShift);
                u64Dr7 |= (static_cast<u64>(bp.u32Length) << u32LenShift);
            }
        }
        rVmcb.oSave.u64Dr7 = u64Dr7;
        bDrDirtied = true;
    }

    // EXITINTINFO re-injection: if a #VMEXIT occurred while the CPU was
    // delivering an event through the IDT, re-inject it so the guest doesn't
    // lose it. Mirrors the VMX IDT-vectoring pattern.
    if (bResume) {
        const u64 u64ExitInt = rVmcb.oControl.u64ExitIntInfo;
        if (u64ExitInt & (1ull << 31)) {
            rVmcb.oControl.u64EventInject = u64ExitInt;
        }
    }

    // VMCB clean bits: tell the CPU which fields we did NOT modify during
    // this exit, so it can skip reloading them. Most exits only touch the
    // guest GP regs (not in the VMCB) and occasionally the control area.
    // NoirVisor pattern: start with all-clean, then dirty the relevant bits.
    // Bit layout (AMD APM Vol 2 Table 15-20):
    //   0=I (intercepts), 1=IOPM, 2=ASID, 3=TPR, 4=NP, 5=CR, 6=DR,
    //   7=DT (GDT/IDT/LDT/TR), 8=SEG, 9=CR2, 10=LBR, 11=AVIC
    if (bResume) {
        u64 u64Clean = 0xFFF;  // all clean by default
        switch (u64Code) {
        case VMEXIT_MSR:
            break;  // MSR handler may change EFER in save area
        case VMEXIT_CR0_WRITE ... (VMEXIT_CR0_WRITE + 15):
            u64Clean &= ~(1ull << 5);  // CR dirty
            break;
        case VMEXIT_DR0_WRITE ... (VMEXIT_DR0_WRITE + 15):
            u64Clean &= ~(1ull << 6);  // DR dirty
            break;
        case VMEXIT_NPF:
            u64Clean &= ~(1ull << 4);  // NP tables may have changed
            break;
        default:
            break;
        }
        if (bDrDirtied)
            u64Clean &= ~(1ull << 6);  // DR dirty from lazy hw breakpoint apply
        rVmcb.oControl.u64VmcbCleanBits = u64Clean;
    }

    // Deferred TLB/NPT flush. Two sources: the IDT guard's older request, and
    // ISlat::Request_Invalidate(), which is what permission changes made from
    // the guest-context IOCTL path use (INVEPT/INVVPID is illegal there). On
    // AMD there is no instruction that flushes NPT from an arbitrary context:
    // the architectural control is VMCB.TLB_CONTROL, consumed by the next
    // VMRUN, which also invalidates cached NPT walks. Each LP therefore
    // compares the shared generation against the last value it flushed and
    // arms its own VMCB here.
    //
    // Do NOT call pSlat->Invalidate() here: the NPT implementation records a
    // deferred request (there is nothing else it can do without a VMCB), so
    // that would bump the generation again and re-arm this flush on every
    // single exit.
    if (pState->pVcpu && pState->pVcpu->pSlat) {
        const u32 u32SlatGen = pState->pVcpu->pSlat->Invalidate_Generation();
        if (u32SlatGen != pState->pVcpu->u32SlatGenSeen) {
            pState->pVcpu->u32SlatGenSeen = u32SlatGen;
            rVmcb.oControl.u32TlbControl = 1;
            rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 4);
        } else if (idt::Idt_Guard().Take_Flush_Pending()) {
            rVmcb.oControl.u32TlbControl = 1;
            rVmcb.oControl.u64VmcbCleanBits &= ~(1ull << 4);
        }
    }

    return bResume;
}

// Thin IRQL wrapper around the whole exit handler. Every path through the
// body - success, fatal teardown, and all the early returns in between - must
// leave the host LP at the IRQL it arrived with. See Handle_Vmx_Exit for the
// detailed rationale (the previous raise-at-top/lower-at-bottom pair leaked
// DISPATCH_LEVEL on every early return).
extern "C" bool Handle_Svm_Exit(SvmState* pState) {
    const KIRQL eOldIrql = KeGetCurrentIrql();
    if (eOldIrql < DISPATCH_LEVEL)
        KeRaiseIrqlToDpcLevel();

    const bool bResume = Handle_Svm_Exit_Body(pState);

    if (eOldIrql < DISPATCH_LEVEL)
        KeLowerIrql(eOldIrql);
    return bResume;
}

IVirtualization* Create_Svm_Backend() {
    static SvmBackend s_oBackend;
    return &s_oBackend;
}

} // namespace animus::amd
