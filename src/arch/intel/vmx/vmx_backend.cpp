// SPDX-License-Identifier: MIT
#include "vmx_backend.hpp"
#include "vmx_defs.hpp"
#include "vmcs.hpp"
#include "../ept/ept.hpp"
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
#include "../../../core/dirty/dirty_log.hpp"
#include "../../../core/debug/debug_state.hpp"
#include "../../../core/slat.hpp"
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
#include "../../../shared/address.hpp"
#include "../../../core/script/expr.hpp"

namespace animus::intel {

class VmxBackend;

struct VmxState {
    u64  aGuestGprs[16];       // 0x00  RAX=0 RCX=1 ... R15=15
    u64  u64GuestRip;          // 0x80
    u64  u64GuestRsp;          // 0x88
    u64  u64GuestRflags;       // 0x90
    u64  u64ExitVm;            // 0x98  nonzero -> teardown
    Vcpu*       pVcpu;
    VmcsRegion* pVmxonRegion;
    Paddr       paVmxonRegion;
    VmcsRegion* pVmcsRegion;
    Paddr       paVmcsRegion;
    void*       pMsrBitmap;
    Paddr       paMsrBitmap;
    void*       pIoBitmapA;
    Paddr       paIoBitmapA;
    void*       pIoBitmapB;
    Paddr       paIoBitmapB;
    u64*        pPmlBuffer;
    Paddr       paPmlBuffer;
    u64*        pEptpList;
    Paddr       paEptpList;
    u8*         pHostStack;
    filter::CpuidFilter*   pCpuidFilter;
    hook::HookManager*     pHookManager;
    spoof::Shapeshift*     pShapeshift;
    VmxBackend*            pBackend;
};

static constexpr u32 HOST_STACK_SIZE = 0x6000;

// Forward declaration so VmxBackend can grant it friendship below. The
// exit handler reaches into VmxBackend's private lazy-apply state (dirty
// flags, change queues, cached address width, dirty log, ...) on every
// VM-exit; without this friend declaration every one of those accesses
// is a private-member violation that fails to compile.
extern "C" bool Handle_Vmx_Exit(VmxState* pState);

// -----------------------------------------------------------------------
// Asm declarations
// -----------------------------------------------------------------------
extern "C" {
bool Asm_Vmx_Launch(VmxState* pState);
void Asm_Vmx_Exit_Handler();
void Asm_Vmcall();
void Asm_Invvpid(u64 u64Type, const void* pDesc);
}

// -----------------------------------------------------------------------
// GDT segment descriptor helpers
// -----------------------------------------------------------------------
namespace {

struct SegInfo {
    u64  u64Base;
    u32  u32Limit;
    u32  u32Ar;
};

SegInfo Read_Seg(u16 u16Sel, u64 u64GdtBase, u16 u16GdtLimit) {
    SegInfo o = {};
    if (u16Sel == 0) {
        o.u32Ar = 0x10000;
        return o;
    }
    const u16 u16Offset = u16Sel & ~7;
    if (u16Offset + 7 > u16GdtLimit) {
        o.u32Ar = 0x10000;
        return o;
    }
    const auto* p = reinterpret_cast<const u8*>(u64GdtBase + u16Offset);
    o.u64Base  = static_cast<u64>(p[2]) | (static_cast<u64>(p[3]) << 8) |
                 (static_cast<u64>(p[4]) << 16) | (static_cast<u64>(p[7]) << 24);
    o.u32Limit = static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) |
                 (static_cast<u32>(p[6] & 0x0F) << 16);
    o.u32Ar    = static_cast<u32>(p[5]) | (static_cast<u32>(p[6] & 0xF0) << 8);
    if (!(o.u32Ar & 0x10)) {
        const auto* pH = reinterpret_cast<const u32*>(p + 8);
        o.u64Base |= static_cast<u64>(*pH) << 32;
    }
    if (o.u32Ar & 0x8000)
        o.u32Limit = (o.u32Limit << 12) | 0xFFF;
    return o;
}

u32 Adjust(u32 u32Desired, u32 u32Msr) {
    const u64 v = cpu::Read_Msr(u32Msr);
    const u32 u32Must1  = static_cast<u32>(v);
    const u32 u32May1   = static_cast<u32>(v >> 32);
    return (u32Desired | u32Must1) & u32May1;
}

struct InvvpidDesc {
    u16 u16Vpid;
    u16 _pad0;
    u32 _pad1;
    u64 u64LinearAddr;
};

void Invvpid_Individual_Addr(u16 u16Vpid, u64 u64Addr) {
    InvvpidDesc oDesc = {};
    oDesc.u16Vpid = u16Vpid;
    oDesc.u64LinearAddr = u64Addr;
    Asm_Invvpid(0, &oDesc);
}

void Invvpid_Single_Context(u16 u16Vpid) {
    InvvpidDesc oDesc = {};
    oDesc.u16Vpid = u16Vpid;
    Asm_Invvpid(1, &oDesc);
}

void Invvpid_Single_Context_Retain_Globals(u16 u16Vpid) {
    InvvpidDesc oDesc = {};
    oDesc.u16Vpid = u16Vpid;
    Asm_Invvpid(3, &oDesc);
}

constexpr u32 PIN_BASED_EXT_INT_EXITING     = 1u << 0;
constexpr u32 PIN_BASED_NMI_EXITING        = 1u << 3;
constexpr u32 PIN_BASED_VIRTUAL_NMI        = 1u << 5;
constexpr u32 PIN_BASED_PREEMPT_TIMER      = 1u << 6;
constexpr u32 CPU_BASED_INT_WINDOW_EXITING = 1u << 2;
constexpr u32 CPU_BASED_NMI_WINDOW_EXITING = 1u << 22;
constexpr u32 CPU_BASED_HLT_EXITING        = 1u << 7;
constexpr u32 CPU_BASED_INVLPG_EXITING     = 1u << 9;
constexpr u32 CPU_BASED_RDPMC_EXITING      = 1u << 11;
constexpr u32 CPU_BASED_RDTSC_EXITING      = 1u << 12;
constexpr u32 CPU_BASED_CR3_LOAD_EXITING   = 1u << 15;
constexpr u32 CPU_BASED_CR3_STORE_EXITING  = 1u << 16;
constexpr u32 CPU_BASED_MOV_DR_EXITING     = 1u << 23;
constexpr u32 CPU_BASED_UNCOND_IO_EXITING  = 1u << 24;
constexpr u32 CPU_BASED_USE_IO_BITMAP      = 1u << 25;
constexpr u32 CPU_BASED_USE_MSR_BITMAP     = 1u << 28;
constexpr u32 CPU_BASED_ACTIVATE_SECONDARY = 1u << 31;
constexpr u32 CPU_BASED2_ENABLE_EPT        = 1u << 1;
constexpr u32 CPU_BASED2_DESC_TABLE_EXIT   = 1u << 2;
constexpr u32 CPU_BASED2_RDTSCP            = 1u << 3;
constexpr u32 CPU_BASED2_ENABLE_VPID       = 1u << 5;
constexpr u32 CPU_BASED2_INVPCID           = 1u << 12;
constexpr u32 CPU_BASED2_ENABLE_PML        = 1u << 17;
constexpr u32 CPU_BASED2_XSAVES           = 1u << 20;
constexpr u32 CPU_BASED2_MBEC             = 1u << 22;
constexpr u32 CPU_BASED2_VMFUNC          = 1u << 13;
constexpr u32 CPU_BASED2_TSC_SCALING     = 1u << 25;
constexpr u32 CPU_BASED2_PAUSE_LOOP_EXIT  = 1u << 10;

constexpr u32 PML_ENTRY_COUNT = 512;
constexpr u32 EXIT_HOST_ADDR_SPACE_SIZE    = 1u << 9;
constexpr u32 EXIT_ACK_INTERRUPT_ON_EXIT   = 1u << 15;
constexpr u32 EXIT_SAVE_IA32_EFER          = 1u << 20;
constexpr u32 EXIT_LOAD_IA32_EFER          = 1u << 21;
constexpr u32 ENTRY_IA32E_MODE_GUEST       = 1u << 9;
constexpr u32 ENTRY_LOAD_IA32_EFER         = 1u << 15;

void Free_Vmx_State(VmxState* p) {
    if (!p) return;
    mem::Contiguous_Free(p->pIoBitmapA);
    mem::Contiguous_Free(p->pIoBitmapB);
    mem::Contiguous_Free(p->pMsrBitmap);
    mem::Contiguous_Free(p->pPmlBuffer);
    mem::Contiguous_Free(p->pEptpList);
    mem::Contiguous_Free(p->pVmcsRegion);
    mem::Contiguous_Free(p->pVmxonRegion);
    mem::Pool_Free(p->pHostStack);
    mem::Pool_Free(p);
}

// CR/DR-access exit qualifications encode the operand
// GPR using the standard register-field encoding, where index 4 = RSP.
// VmxState::aGuestGprs never stores RSP (Vmx_Guest_Entry/exit asm never
// writes slot 4 - see vmx_asm.asm's layout comment) because the CPU
// tracks it via the VMCS guest-state area instead. Reading/writing
// aGuestGprs[4] directly for a "MOV CR/DR, RSP" or "MOV RSP, CR/DR"
// touches stale/discarded memory instead of the real guest RSP.
static inline u64 Read_Cr_Dr_Gpr(u32 u32Gpr, const VmxState* pState) {
    if (u32Gpr == 4) {
        u64 u64Rsp = 0;
        __vmx_vmread(VMCS_GUEST_RSP, &u64Rsp);
        return u64Rsp;
    }
    return pState->aGuestGprs[u32Gpr];
}

static inline void Write_Cr_Dr_Gpr(u32 u32Gpr, VmxState* pState, u64 u64Val) {
    if (u32Gpr == 4) {
        __vmx_vmwrite(VMCS_GUEST_RSP, u64Val);
        return;
    }
    pState->aGuestGprs[u32Gpr] = u64Val;
}

// Debuggee transparency: a VM exit for one of these reasons means we are
// software-emulating an instruction the CPU never actually retired (we
// read/compute the result, then manually advance RIP past it). Real
// hardware guarantees that if RFLAGS.TF was set when such an instruction
// began, a #DB single-step trap fires immediately after it retires -
// but nothing delivers that #DB on its own here, since the instruction
// never really executed. A guest can use this as an anti-hypervisor
// check: set TF, execute CPUID, see whether the expected #DB arrives.
// Paraphrase of the idea in HyperDbg's hyperevade (GPL-3) - our
// classification list and injection path are original. Exits that are
// NOT emulated-instruction retirement (exceptions, interrupts, EPT
// faults, the MTF single-stepping mechanism itself) are excluded.
static bool Is_Emulated_Instruction_Exit(u32 u32Reason) {
    switch (u32Reason) {
    case VMX_REASON_CPUID:
    case VMX_REASON_RDMSR:
    case VMX_REASON_WRMSR:
    case VMX_REASON_VMCALL:
    case VMX_REASON_GDTR_IDTR_ACCESS:
    case VMX_REASON_LDTR_TR_ACCESS:
    case VMX_REASON_CR_ACCESS:
    case VMX_REASON_DR_ACCESS:
    case VMX_REASON_IO_INSTRUCTION:
    case VMX_REASON_RDTSC:
    case VMX_REASON_RDTSCP:
    case VMX_REASON_RDPMC:
    case VMX_REASON_WBINVD:
    case VMX_REASON_INVLPG:
    case VMX_REASON_XSETBV:
    case VMX_REASON_MWAIT:
    case VMX_REASON_INVPCID:
    case VMX_REASON_XRSTORS:
        return true;
    default:
        return false;
    }
}

} // namespace

// Forward declaration: the friend declaration inside VmxBackend below must
// name this exact function (a friend declaration alone does not make the
// name visible to ordinary lookup), and the IRQL wrapper further down
// calls it. The class itself must be complete before this definition so
// its private lazy-apply state is accessible.
static bool Handle_Vmx_Exit_Body(VmxState* pState);

// -----------------------------------------------------------------------
// VmxBackend
//
// Deliberately NOT in an anonymous namespace. VmxState::pBackend is typed as
// animus::intel::VmxBackend (forward declared above), so defining the class
// in namespace { ... } created a second, unrelated type and left every
// pBackend->member access in the exit handler looking at an incomplete type.
// It also silently broke the friend declaration below: a friend declared
// inside an unnamed namespace names a function in that unnamed namespace, not
// the namespace-scope Handle_Vmx_Exit_Body it was meant to grant access to.
// -----------------------------------------------------------------------
class VmxBackend final : public IVirtualization {
    friend bool Handle_Vmx_Exit_Body(VmxState* pState);

public:
    Status Probe() override {
        ANIMUS_TRACE_FN();
        const u32 u32Ecx = cpu::Cpuid(x86::CPUID_FEATURES).u32Ecx;
        if (!Test_Bit(u32Ecx, x86::CPUID_FEATURES_ECX_VMX)) {
            ANIMUS_ERR("VMX not reported by CPUID");
            return Status::NOT_SUPPORTED;
        }

        u64 u64Fc = cpu::Read_Msr(x86::IA32_FEATURE_CONTROL);
        if (!(u64Fc & x86::FEATURE_CONTROL_LOCK)) {
            ANIMUS_INFO("IA32_FEATURE_CONTROL unlocked; enabling VMX + locking");
            cpu::Write_Msr(x86::IA32_FEATURE_CONTROL,
                u64Fc | x86::FEATURE_CONTROL_LOCK | x86::FEATURE_CONTROL_VMX_OUTSIDE_SMX);
            u64Fc = cpu::Read_Msr(x86::IA32_FEATURE_CONTROL);
        }
        if (!(u64Fc & x86::FEATURE_CONTROL_VMX_OUTSIDE_SMX)) {
            ANIMUS_ERR("VMX locked off by firmware");
            return Status::DISABLED_BY_FIRMWARE;
        }

        const u64 u64Basic = cpu::Read_Msr(x86::IA32_VMX_BASIC);
        m_u32RevisionId = static_cast<u32>(u64Basic & VMX_BASIC_REVISION_MASK);
        m_bTrueCtls     = !!(u64Basic & VMX_BASIC_TRUE_CTL_BIT);
        ANIMUS_DEBUG("VMX rev=%u trueCtls=%u", m_u32RevisionId, m_bTrueCtls);

        const u32 uProcMsr = m_bTrueCtls ? IA32_VMX_TRUE_PROCBASED_CTLS : IA32_VMX_PROCBASED_CTLS;
        const u32 u32ProcAdj = Adjust(CPU_BASED_ACTIVATE_SECONDARY, uProcMsr);
        m_bHasSecondary = !!(u32ProcAdj & CPU_BASED_ACTIVATE_SECONDARY);

        // Address width (MAXPHYADDR / virtual bits) - used for correct
        // Address width for EPT masks and WRMSR canonicality checks.
        m_oAddrWidth.Init();
        ANIMUS_INFO("VMX: MAXPHYADDR=%u virt=%u bits",
                     m_oAddrWidth.u8PhysBits, m_oAddrWidth.u8VirtBits);

        {
            const u32 uPinMsr = m_bTrueCtls ? IA32_VMX_TRUE_PINBASED_CTLS : IA32_VMX_PINBASED_CTLS;
            const u64 u64Pin  = cpu::Read_Msr(uPinMsr);
            const u32 u32PinMay1 = static_cast<u32>(u64Pin >> 32);
            m_bHasPreemptTimer = !!(u32PinMay1 & PIN_BASED_PREEMPT_TIMER);
            ANIMUS_INFO("VMX pin caps: preempt_timer=%u", m_bHasPreemptTimer);
        }

        if (m_bHasSecondary) {
            const u64 u64Proc2 = cpu::Read_Msr(IA32_VMX_PROCBASED_CTLS2);
            const u32 u32May1  = static_cast<u32>(u64Proc2 >> 32);
            m_bHasEpt  = !!(u32May1 & CPU_BASED2_ENABLE_EPT);
            m_bHasVpid = !!(u32May1 & CPU_BASED2_ENABLE_VPID);
            m_bHasDescExit = !!(u32May1 & CPU_BASED2_DESC_TABLE_EXIT);
            m_bHasPml  = !!(u32May1 & CPU_BASED2_ENABLE_PML) && m_bHasEpt;
            m_bHasMbec   = !!(u32May1 & CPU_BASED2_MBEC) && m_bHasEpt;
            // m_oEpt has no VMCS of its own to read CPU_BASED2_MBEC back
            // from - told directly so Map_Page_Perm_Split_Exec knows
            // whether hardware is actually consulting EPT_XU (see
            // ept.hpp's Set_Mode_Based_Execute comment).
            m_oEpt.Set_Mode_Based_Execute(m_bHasMbec);
            m_bHasVmfunc    = !!(u32May1 & CPU_BASED2_VMFUNC) && m_bHasEpt;
            m_bHasTscScale  = !!(u32May1 & CPU_BASED2_TSC_SCALING);

            // Check for execute-only EPT support (IA32_VMX_EPT_VPID_CAP[0]).
            if (m_bHasEpt) {
                constexpr u32 IA32_VMX_EPT_VPID_CAP = 0x48C;
                const u64 u64Cap = cpu::Read_Msr(IA32_VMX_EPT_VPID_CAP);
                m_bExecOnlyEpt = !!(u64Cap & 1);
            }

            ANIMUS_INFO("VMX secondary: EPT=%u VPID=%u PML=%u ExecOnly=%u MBEC=%u VMFUNC=%u TscScale=%u DescExit=%u",
                         m_bHasEpt, m_bHasVpid, m_bHasPml, m_bExecOnlyEpt,
                         m_bHasMbec, m_bHasVmfunc, m_bHasTscScale,
                         m_bHasDescExit);
        } else {
            ANIMUS_WARN("VMX secondary proc controls not available (pre-Nehalem?)");
        }

        if (m_bHasEpt) {
            const Status eEpt = m_oEpt.Build_Identity_Map();
            if (eEpt != Status::OK) {
                // Fallback: fail open into the existing no-SLAT path rather
                // than aborting VMX setup on one failed allocation. Hooks and
                // W^X are already gated on m_bHasEpt; without SLAT they are
                // simply unavailable, which is a documented degraded mode.
                ANIMUS_ERR("EPT build failed; running without SLAT");
                m_bHasEpt = false;
            } else {
                m_oHooks.Init(&m_oEpt);
            }
        } else {
            ANIMUS_WARN("EPT not available; running without SLAT");
        }

        m_oCpuid.Register(1, filter::CpuidFilter::SUBLEAF_ANY,
                          filter::CpuidFilter::Filter_Hide_Hv_Bit);
        m_oCpuid.Register(0x40000000, filter::CpuidFilter::SUBLEAF_ANY,
                          filter::CpuidFilter::Filter_Hv_Vendor);

        m_oShape.Init(&m_oCpuid);
        m_oShape.Register_Cpuid_Filters();

        // the MSR-intercept queue and CPUID-override
        // array are shared across every LP's VM-exit handler plus the
        // IOCTL producer thread; both need real mutual exclusion, not a
        // dirty-flag heuristic. See Set_Msr_Intercept/Clear_Msr_Intercept
        // and Add_Cpuid_Override/Filter_Cpuid_Override below.
        KeInitializeSpinLock(&m_oMsrQueueLock);
        KeInitializeSpinLock(&m_oIoQueueLock);
        KeInitializeSpinLock(&m_oCpuidLock);

        ANIMUS_INFO("VMX available");
        return Status::OK;
    }

    Status Enable_On_Cpu() override {
        u64 u64Fc = cpu::Read_Msr(x86::IA32_FEATURE_CONTROL);
        if (!(u64Fc & x86::FEATURE_CONTROL_LOCK)) {
            cpu::Write_Msr(x86::IA32_FEATURE_CONTROL,
                u64Fc | x86::FEATURE_CONTROL_LOCK | x86::FEATURE_CONTROL_VMX_OUTSIDE_SMX);
            u64Fc = cpu::Read_Msr(x86::IA32_FEATURE_CONTROL);
        }
        if (!(u64Fc & x86::FEATURE_CONTROL_VMX_OUTSIDE_SMX)) {
            ANIMUS_ERR("VMX locked off on this LP");
            return Status::DISABLED_BY_FIRMWARE;
        }

        u64 u64Cr0 = cpu::Read_Cr0();
        u64Cr0 |= static_cast<u32>(cpu::Read_Msr(IA32_VMX_CR0_FIXED0));
        u64Cr0 &= cpu::Read_Msr(IA32_VMX_CR0_FIXED1);
        cpu::Write_Cr0(u64Cr0);

        u64 u64Cr4 = cpu::Read_Cr4();
        u64Cr4 |= static_cast<u32>(cpu::Read_Msr(IA32_VMX_CR4_FIXED0));
        u64Cr4 &= cpu::Read_Msr(IA32_VMX_CR4_FIXED1);
        u64Cr4 |= CR4_VMXE;
        cpu::Write_Cr4(u64Cr4);
        return Status::OK;
    }

    void Disable_On_Cpu(Vcpu& oVcpu) override {
        if (oVcpu.pVendorState) {
            Asm_Vmcall();
            auto* p = static_cast<VmxState*>(oVcpu.pVendorState);
            Free_Vmx_State(p);
            oVcpu.pVendorState = nullptr;
        } else {
            // Enable_On_Cpu succeeded but Setup_Vcpu failed before VMLAUNCH:
            // just clear CR4.VMXE so the LP is back to normal.
            if (cpu::Read_Cr4() & CR4_VMXE)
                cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        }
    }

    Status Setup_Vcpu(Vcpu& oVcpu) override {
        ANIMUS_TRACE_FN();

        auto* pState = static_cast<VmxState*>(mem::Pool_Alloc(sizeof(VmxState)));
        if (!pState) return Status::OUT_OF_MEMORY;
        RtlZeroMemory(pState, sizeof(VmxState));
        pState->pVcpu = &oVcpu;

        // VMXON region
        pState->pVmxonRegion = static_cast<VmcsRegion*>(mem::Contiguous_Alloc(PAGE_SIZE));
        if (!pState->pVmxonRegion) { Free_Vmx_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paVmxonRegion = mem::Virt_To_Phys(pState->pVmxonRegion);
        pState->pVmxonRegion->u32RevisionId = m_u32RevisionId;

        if (__vmx_on(&pState->paVmxonRegion) != 0) {
            ANIMUS_ERR("VMXON failed");
            Free_Vmx_State(pState); return Status::FAILED;
        }

        // VMCS region
        pState->pVmcsRegion = static_cast<VmcsRegion*>(mem::Contiguous_Alloc(PAGE_SIZE));
        if (!pState->pVmcsRegion) { __vmx_off(); Free_Vmx_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paVmcsRegion = mem::Virt_To_Phys(pState->pVmcsRegion);
        pState->pVmcsRegion->u32RevisionId = m_u32RevisionId;

        if (__vmx_vmclear(&pState->paVmcsRegion) != 0) { __vmx_off(); Free_Vmx_State(pState); return Status::FAILED; }
        if (__vmx_vmptrld(&pState->paVmcsRegion) != 0) { __vmx_off(); Free_Vmx_State(pState); return Status::FAILED; }

        // MSR bitmap - defaults to pass-through, then intercept specific MSRs.
        pState->pMsrBitmap = mem::Contiguous_Alloc(PAGE_SIZE);
        if (!pState->pMsrBitmap) { __vmx_off(); Free_Vmx_State(pState); return Status::OUT_OF_MEMORY; }
        pState->paMsrBitmap = mem::Virt_To_Phys(pState->pMsrBitmap);
        {
            void* pBm = pState->pMsrBitmap;
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_EFER, true, true);
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_FEATURE_CONTROL, true, true);
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_SYSENTER_CS, true, true);
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_SYSENTER_ESP, true, true);
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_SYSENTER_EIP, true, true);
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_FS_BASE, true, true);
            filter::MsrFilter::Set_Vmx_Intercept(pBm, x86::IA32_GS_BASE, true, true);
        }

        // I/O bitmaps - two 4 KB pages covering ports 0x0000-0xFFFF.
        // Bitmap A covers ports 0x0000-0x7FFF, B covers 0x8000-0xFFFF.
        // All zeros = pass through all I/O.
        pState->pIoBitmapA = mem::Contiguous_Alloc(PAGE_SIZE);
        pState->pIoBitmapB = mem::Contiguous_Alloc(PAGE_SIZE);
        if (!pState->pIoBitmapA || !pState->pIoBitmapB) {
            __vmx_off(); Free_Vmx_State(pState); return Status::OUT_OF_MEMORY;
        }
        pState->paIoBitmapA = mem::Virt_To_Phys(pState->pIoBitmapA);
        pState->paIoBitmapB = mem::Virt_To_Phys(pState->pIoBitmapB);

        // PML buffer (512 x 8 bytes = 4 KB, one per VCPU).
        if (m_bHasPml) {
            pState->pPmlBuffer = static_cast<u64*>(mem::Contiguous_Alloc(PAGE_SIZE));
            if (!pState->pPmlBuffer) { __vmx_off(); Free_Vmx_State(pState); return Status::OUT_OF_MEMORY; }
            pState->paPmlBuffer = mem::Virt_To_Phys(pState->pPmlBuffer);
        }

        // EPTP list page for VMFUNC EPTP switching (512 x 8 = 4 KB).
        if (m_bHasVmfunc) {
            pState->pEptpList = static_cast<u64*>(mem::Contiguous_Alloc(PAGE_SIZE));
            if (!pState->pEptpList) { __vmx_off(); Free_Vmx_State(pState); return Status::OUT_OF_MEMORY; }
            RtlZeroMemory(pState->pEptpList, PAGE_SIZE);
            pState->paEptpList = mem::Virt_To_Phys(pState->pEptpList);
            if (m_bHasEpt)
                pState->pEptpList[0] = m_oEpt.Root_Pointer();
        }

        // Host stack
        pState->pHostStack = static_cast<u8*>(mem::Pool_Alloc(HOST_STACK_SIZE));
        if (!pState->pHostStack) { __vmx_off(); Free_Vmx_State(pState); return Status::OUT_OF_MEMORY; }
        RtlZeroMemory(pState->pHostStack, HOST_STACK_SIZE);
        uptr uTop = reinterpret_cast<uptr>(pState->pHostStack) + HOST_STACK_SIZE - 2 * sizeof(void*);
        uTop &= ~0xFull;
        *reinterpret_cast<VmxState**>(uTop) = pState;

        // ------ VMCS control fields ------
        const u32 uPinMsr  = m_bTrueCtls ? IA32_VMX_TRUE_PINBASED_CTLS  : IA32_VMX_PINBASED_CTLS;
        const u32 uProcMsr = m_bTrueCtls ? IA32_VMX_TRUE_PROCBASED_CTLS : IA32_VMX_PROCBASED_CTLS;
        const u32 uExMsr   = m_bTrueCtls ? IA32_VMX_TRUE_EXIT_CTLS      : IA32_VMX_EXIT_CTLS;
        const u32 uEnMsr   = m_bTrueCtls ? IA32_VMX_TRUE_ENTRY_CTLS     : IA32_VMX_ENTRY_CTLS;

        u32 u32ProcDesired = CPU_BASED_USE_MSR_BITMAP | CPU_BASED_USE_IO_BITMAP;
        if (m_bHasSecondary)
            u32ProcDesired |= CPU_BASED_ACTIVATE_SECONDARY;

        u32 u32PinDesired = PIN_BASED_NMI_EXITING;
        if (m_bHasPreemptTimer)
            u32PinDesired |= PIN_BASED_PREEMPT_TIMER;
        __vmx_vmwrite(VMCS_CTRL_PIN_BASED, Adjust(u32PinDesired, uPinMsr));
        __vmx_vmwrite(VMCS_CTRL_CPU_BASED, Adjust(u32ProcDesired, uProcMsr));

        if (m_bHasSecondary) {
            u32 u32Proc2Desired = 0;
            if (m_bHasEpt)  u32Proc2Desired |= CPU_BASED2_ENABLE_EPT;
            if (m_bHasVpid) u32Proc2Desired |= CPU_BASED2_ENABLE_VPID;
            // PML is NOT requested here even when hardware supports it: the
            // bit only goes live once Enable_Pml() has initialized the
            // software DirtyLog ring (see m_oPmlDirty lazy-apply below).
            // Requesting it unconditionally would let PML_FULL exits fire
            // into an uninitialized ring before any IOCTL ever ran.
            if (m_bHasMbec)   u32Proc2Desired |= CPU_BASED2_MBEC;
            if (m_bHasVmfunc)    u32Proc2Desired |= CPU_BASED2_VMFUNC;
            if (m_bHasTscScale)  u32Proc2Desired |= CPU_BASED2_TSC_SCALING;
            u32Proc2Desired |= CPU_BASED2_RDTSCP | CPU_BASED2_INVPCID |
                               CPU_BASED2_XSAVES | CPU_BASED2_PAUSE_LOOP_EXIT;
            const u32 u32Proc2 = Adjust(u32Proc2Desired, IA32_VMX_PROCBASED_CTLS2);
            __vmx_vmwrite(VMCS_CTRL_CPU_BASED2, u32Proc2);

            if (u32Proc2 & CPU_BASED2_PAUSE_LOOP_EXIT) {
                __vmx_vmwrite(VMCS_CTRL_PLE_GAP, 128);
                __vmx_vmwrite(VMCS_CTRL_PLE_WINDOW, 4096);
            }

            if ((u32Proc2 & CPU_BASED2_VMFUNC) && pState->pEptpList) {
                __vmx_vmwrite(VMCS_CTRL_VMFUNC_CONTROLS_FULL, 1ull);  // bit 0 = EPTP switching
                __vmx_vmwrite(VMCS_CTRL_EPTP_LIST_ADDR_FULL, pState->paEptpList);
            }

            // 1:1 unless Shapeshift is configured for TscMode::SCALE - same
            // Q48 fixed-point ratio Adjust_Tsc uses for the intercepted-
            // RDTSC software path, so both paths report consistent values
            // (11).
            if (u32Proc2 & CPU_BASED2_TSC_SCALING) {
                const u64 u64Mul = (m_oShape.Tsc_Mode() == spoof::TscMode::SCALE)
                                        ? m_oShape.Tsc_Scale_Mul()
                                        : (1ull << 48);
                __vmx_vmwrite(VMCS_CTRL_TSC_MULTIPLIER_FULL, u64Mul);
            }
        }

        if (m_bHasPreemptTimer)
            __vmx_vmwrite(VMCS_GUEST_PREEMPT_TIMER_VALUE, 0xFFFFFFFFull);

        u32 u32ExitDesired = EXIT_HOST_ADDR_SPACE_SIZE | EXIT_ACK_INTERRUPT_ON_EXIT |
                             EXIT_SAVE_IA32_EFER | EXIT_LOAD_IA32_EFER;
        if (m_bHasPreemptTimer)
            u32ExitDesired |= (1u << 22);  // save VMX preemption timer on exit
        __vmx_vmwrite(VMCS_CTRL_VMEXIT_CONTROLS,
            Adjust(u32ExitDesired, uExMsr));
        __vmx_vmwrite(VMCS_CTRL_VMENTRY_CONTROLS,
            Adjust(ENTRY_IA32E_MODE_GUEST | ENTRY_LOAD_IA32_EFER, uEnMsr));

        __vmx_vmwrite(VMCS_CTRL_EXCEPTION_BITMAP, 0);
        __vmx_vmwrite(VMCS_CTRL_PAGEFAULT_ERRCODE_MASK, 0);
        __vmx_vmwrite(VMCS_CTRL_PAGEFAULT_ERRCODE_MATCH, 0);
        __vmx_vmwrite(VMCS_CTRL_CR3_TARGET_COUNT, 0);
        __vmx_vmwrite(VMCS_CTRL_VMEXIT_MSR_STORE_COUNT, 0);
        __vmx_vmwrite(VMCS_CTRL_VMEXIT_MSR_LOAD_COUNT, 0);
        __vmx_vmwrite(VMCS_CTRL_VMENTRY_MSR_LOAD_COUNT, 0);
        __vmx_vmwrite(VMCS_CTRL_MSR_BITMAP_FULL, pState->paMsrBitmap);
        __vmx_vmwrite(VMCS_CTRL_IO_BITMAP_A_FULL, pState->paIoBitmapA);
        __vmx_vmwrite(VMCS_CTRL_IO_BITMAP_B_FULL, pState->paIoBitmapB);

        if (m_bHasEpt)
            __vmx_vmwrite(VMCS_CTRL_EPT_POINTER_FULL, m_oEpt.Root_Pointer());
        // VPID: per-VCPU (index + 1) avoids flushing every VP's TLB on context switch.
        // VPID 0 is reserved (means "current VPID", i.e. no tag).
        if (m_bHasVpid)
            __vmx_vmwrite(VMCS_CTRL_VPID, static_cast<u64>(oVcpu.u32Index + 1));

        __vmx_vmwrite(VMCS_GUEST_LINK_POINTER_FULL, 0xFFFFFFFF'FFFFFFFFull);

        // ------ Read current CPU state ------
        cpu::DescTableReg oGdtr = {}, oIdtr = {};
        cpu::Asm_Sgdt(&oGdtr);
        cpu::Asm_Sidt(&oIdtr);
        const u16 u16Es   = cpu::Asm_Read_Es();
        const u16 u16Cs   = cpu::Asm_Read_Cs();
        const u16 u16Ss   = cpu::Asm_Read_Ss();
        const u16 u16Ds   = cpu::Asm_Read_Ds();
        const u16 u16Fs   = cpu::Asm_Read_Fs();
        const u16 u16Gs   = cpu::Asm_Read_Gs();
        const u16 u16Tr   = cpu::Asm_Read_Tr();
        const u16 u16Ldtr = cpu::Asm_Read_Ldtr();

        const SegInfo oEsI   = Read_Seg(u16Es,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oCsI   = Read_Seg(u16Cs,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oSsI   = Read_Seg(u16Ss,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oDsI   = Read_Seg(u16Ds,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oFsI   = Read_Seg(u16Fs,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oGsI   = Read_Seg(u16Gs,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oTrI   = Read_Seg(u16Tr,   oGdtr.u64Base, oGdtr.u16Limit);
        const SegInfo oLdtrI = Read_Seg(u16Ldtr, oGdtr.u64Base, oGdtr.u16Limit);

        const u64 u64FsBase = cpu::Read_Msr(x86::IA32_FS_BASE);
        const u64 u64GsBase = cpu::Read_Msr(x86::IA32_GS_BASE);
        const u64 u64Efer   = cpu::Read_Msr(x86::IA32_EFER);
        const u64 u64Cr0    = cpu::Read_Cr0();
        const u64 u64Cr3    = cpu::Read_Cr3();
        const u64 u64Cr4    = cpu::Read_Cr4();
        const u64 u64SysenterCs  = cpu::Read_Msr(x86::IA32_SYSENTER_CS);
        const u64 u64SysenterEsp = cpu::Read_Msr(x86::IA32_SYSENTER_ESP);
        const u64 u64SysenterEip = cpu::Read_Msr(x86::IA32_SYSENTER_EIP);

        // ------ Guest state = current host state ------
        __vmx_vmwrite(VMCS_GUEST_ES_SELECTOR, u16Es);
        __vmx_vmwrite(VMCS_GUEST_CS_SELECTOR, u16Cs);
        __vmx_vmwrite(VMCS_GUEST_SS_SELECTOR, u16Ss);
        __vmx_vmwrite(VMCS_GUEST_DS_SELECTOR, u16Ds);
        __vmx_vmwrite(VMCS_GUEST_FS_SELECTOR, u16Fs);
        __vmx_vmwrite(VMCS_GUEST_GS_SELECTOR, u16Gs);
        __vmx_vmwrite(VMCS_GUEST_TR_SELECTOR, u16Tr);
        __vmx_vmwrite(VMCS_GUEST_LDTR_SELECTOR, u16Ldtr);

        __vmx_vmwrite(VMCS_GUEST_ES_BASE, oEsI.u64Base);
        __vmx_vmwrite(VMCS_GUEST_CS_BASE, oCsI.u64Base);
        __vmx_vmwrite(VMCS_GUEST_SS_BASE, oSsI.u64Base);
        __vmx_vmwrite(VMCS_GUEST_DS_BASE, oDsI.u64Base);
        __vmx_vmwrite(VMCS_GUEST_FS_BASE, u64FsBase);
        __vmx_vmwrite(VMCS_GUEST_GS_BASE, u64GsBase);
        __vmx_vmwrite(VMCS_GUEST_TR_BASE, oTrI.u64Base);
        __vmx_vmwrite(VMCS_GUEST_LDTR_BASE, oLdtrI.u64Base);
        __vmx_vmwrite(VMCS_GUEST_GDTR_BASE, oGdtr.u64Base);
        __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, oIdtr.u64Base);

        __vmx_vmwrite(VMCS_GUEST_ES_LIMIT, oEsI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_CS_LIMIT, oCsI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_SS_LIMIT, oSsI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_DS_LIMIT, oDsI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_FS_LIMIT, oFsI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_GS_LIMIT, oGsI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_TR_LIMIT, oTrI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_LDTR_LIMIT, oLdtrI.u32Limit);
        __vmx_vmwrite(VMCS_GUEST_GDTR_LIMIT, oGdtr.u16Limit);
        __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, oIdtr.u16Limit);

        __vmx_vmwrite(VMCS_GUEST_ES_AR, oEsI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_CS_AR, oCsI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_SS_AR, oSsI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_DS_AR, oDsI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_FS_AR, oFsI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_GS_AR, oGsI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_TR_AR, oTrI.u32Ar);
        __vmx_vmwrite(VMCS_GUEST_LDTR_AR, oLdtrI.u32Ar);

        __vmx_vmwrite(VMCS_GUEST_CR0, u64Cr0);
        __vmx_vmwrite(VMCS_GUEST_CR3, u64Cr3);
        __vmx_vmwrite(VMCS_GUEST_CR4, u64Cr4);
        __vmx_vmwrite(VMCS_GUEST_DR7, __readdr(7));
        __vmx_vmwrite(VMCS_GUEST_IA32_EFER_FULL, u64Efer);
        oVcpu.u64GuestEferShadow = u64Efer;
        __vmx_vmwrite(VMCS_GUEST_IA32_DEBUGCTL_FULL, cpu::Read_Msr(x86::IA32_DEBUGCTL));
        __vmx_vmwrite(VMCS_GUEST_SYSENTER_CS,  u64SysenterCs);
        __vmx_vmwrite(VMCS_GUEST_SYSENTER_ESP, u64SysenterEsp);
        __vmx_vmwrite(VMCS_GUEST_SYSENTER_EIP, u64SysenterEip);
        __vmx_vmwrite(VMCS_GUEST_ACTIVITY_STATE, 0);
        __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, 0);
        __vmx_vmwrite(VMCS_GUEST_PENDING_DBG, 0);
        // RSP, RIP, RFLAGS set by the asm stub just before VMLAUNCH

        // ------ Host state ------
        __vmx_vmwrite(VMCS_HOST_ES_SELECTOR, u16Es & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_CS_SELECTOR, u16Cs & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_SS_SELECTOR, u16Ss & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_DS_SELECTOR, u16Ds & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_FS_SELECTOR, u16Fs & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_GS_SELECTOR, u16Gs & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_TR_SELECTOR, u16Tr & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_CR0, u64Cr0);
        __vmx_vmwrite(VMCS_HOST_CR3, u64Cr3);
        __vmx_vmwrite(VMCS_HOST_CR4, u64Cr4);
        __vmx_vmwrite(VMCS_HOST_FS_BASE, u64FsBase);
        __vmx_vmwrite(VMCS_HOST_GS_BASE, u64GsBase);
        __vmx_vmwrite(VMCS_HOST_TR_BASE, oTrI.u64Base);
        __vmx_vmwrite(VMCS_HOST_GDTR_BASE, oGdtr.u64Base);
        __vmx_vmwrite(VMCS_HOST_IDTR_BASE, oIdtr.u64Base);
        __vmx_vmwrite(VMCS_HOST_IA32_EFER_FULL, u64Efer);
        __vmx_vmwrite(VMCS_HOST_SYSENTER_CS,  u64SysenterCs);
        __vmx_vmwrite(VMCS_HOST_SYSENTER_ESP, u64SysenterEsp);
        __vmx_vmwrite(VMCS_HOST_SYSENTER_EIP, u64SysenterEip);
        __vmx_vmwrite(VMCS_HOST_RSP, uTop);
        __vmx_vmwrite(VMCS_HOST_RIP, reinterpret_cast<uptr>(Asm_Vmx_Exit_Handler));

        // ------ TSC offset ------
        // If Shapeshift has a TSC offset configured, write it to the VMCS
        // hardware field so the CPU applies it without causing exits.
        if (m_oShape.Tsc_Mode() == spoof::TscMode::OFFSET) {
            __vmx_vmwrite(VMCS_CTRL_TSC_OFFSET_FULL,
                          static_cast<u64>(m_oShape.Tsc_Offset()));
        }

        // ------ CR0/CR4 guest/host masks and read shadows ------
        // The CPU handles CR reads/writes for bits where the mask is 0 without
        // causing a VM exit. Bits where the mask is 1 are "host-owned" - the
        // guest reads the shadow value and writes cause exits.
        {
            u64 u64Cr0Mask = 0, u64Cr0Shadow = 0;
            u64 u64Cr4Mask = 0, u64Cr4Shadow = 0;
            if (m_oShape.Get_Cr_Shadow(u64Cr0Mask, u64Cr0Shadow,
                                       u64Cr4Mask, u64Cr4Shadow)) {
                __vmx_vmwrite(VMCS_CTRL_CR0_GUEST_HOST_MASK, u64Cr0Mask);
                __vmx_vmwrite(VMCS_CTRL_CR0_READ_SHADOW, u64Cr0Shadow);
                __vmx_vmwrite(VMCS_CTRL_CR4_GUEST_HOST_MASK, u64Cr4Mask);
                __vmx_vmwrite(VMCS_CTRL_CR4_READ_SHADOW, u64Cr4Shadow);
            } else {
                __vmx_vmwrite(VMCS_CTRL_CR0_GUEST_HOST_MASK, 0);
                __vmx_vmwrite(VMCS_CTRL_CR0_READ_SHADOW, u64Cr0);
                __vmx_vmwrite(VMCS_CTRL_CR4_GUEST_HOST_MASK, 0);
                __vmx_vmwrite(VMCS_CTRL_CR4_READ_SHADOW, u64Cr4);
            }
            // Remember the base mask so IOCTL_CR_WRITE_INTERCEPT's lazy apply
            // can compose with it instead of clobbering Shapeshift's bits.
            m_u64Cr0BaseMask = u64Cr0Mask;
            m_u64Cr4BaseMask = u64Cr4Mask;
        }

        // ------ Enter guest mode ------
        pState->pCpuidFilter = &m_oCpuid;
        pState->pHookManager = m_bHasEpt ? &m_oHooks : nullptr;
        pState->pShapeshift  = &m_oShape;
        pState->pBackend     = this;
        oVcpu.pVendorState = pState;
        oVcpu.pSlat        = m_bHasEpt ? &m_oEpt : nullptr;

        if (Asm_Vmx_Launch(pState)) {
            ANIMUS_ERR("VMLAUNCH failed");
            u64 u64Err = 0;
            __vmx_vmread(VMCS_RO_INSTR_ERROR, &u64Err);
            ANIMUS_ERR("VM-instruction error: %llu", u64Err);
            __vmx_off();
            oVcpu.pVendorState = nullptr;
            Free_Vmx_State(pState);
            return Status::FAILED;
        }

        ANIMUS_DEBUG("[LP %u] VMX guest mode active", oVcpu.u32Index);
        return Status::OK;
    }

    Status Run(Vcpu&) override { return Status::OK; }

    ExitReason Classify_Exit(const Vcpu& oVcpu) override {
        u64 u64Reason = 0;
        __vmx_vmread(VMCS_RO_EXIT_REASON, &u64Reason);
        const u32 r = static_cast<u32>(u64Reason) & VMX_EXIT_REASON_MASK;
        switch (r) {
        case VMX_REASON_CPUID:          return ExitReason::CPUID;
        case VMX_REASON_RDMSR:          return ExitReason::RDMSR;
        case VMX_REASON_WRMSR:          return ExitReason::WRMSR;
        case VMX_REASON_VMCALL:         return ExitReason::VMCALL;
        case VMX_REASON_CR_ACCESS:      return ExitReason::CR_ACCESS;
        case VMX_REASON_DR_ACCESS:      return ExitReason::DR_ACCESS;
        case VMX_REASON_IO_INSTRUCTION: return ExitReason::IO_INSTRUCTION;
        case VMX_REASON_EXCEPTION_NMI:  return ExitReason::EXCEPTION;
        case VMX_REASON_EXTERNAL_INT:   return ExitReason::EXTERNAL_INTERRUPT;
        case VMX_REASON_HLT:           return ExitReason::HLT;
        case VMX_REASON_EPT_VIOLATION:  return ExitReason::EPT_NPT_FAULT;
        case VMX_REASON_TRIPLE_FAULT:   return ExitReason::TRIPLE_FAULT;
        case VMX_REASON_INVALID_STATE:  return ExitReason::INVALID_GUEST_STATE;
        case VMX_REASON_RDTSC:          return ExitReason::RDTSC;
        case VMX_REASON_RDTSCP:         return ExitReason::RDTSCP;
        case VMX_REASON_INVD:           return ExitReason::INVD;
        case VMX_REASON_INVLPG:         return ExitReason::INVLPG;
        case VMX_REASON_XSETBV:         return ExitReason::XSETBV;
        case VMX_REASON_RDPMC:          return ExitReason::RDPMC;
        case VMX_REASON_PAUSE:          return ExitReason::PAUSE;
        case VMX_REASON_WBINVD:         return ExitReason::WBINVD;
        case VMX_REASON_INVPCID:        return ExitReason::INVPCID;
        case VMX_REASON_VMFUNC:         return ExitReason::VMFUNC;
        case VMX_REASON_PREEMPT_TIMER:  return ExitReason::PREEMPT_TIMER;
        case VMX_REASON_XSAVES:         return ExitReason::XSAVES;
        case VMX_REASON_XRSTORS:        return ExitReason::XSAVES;
        case VMX_REASON_MTF:            return ExitReason::MTF;
        case VMX_REASON_MONITOR:        return ExitReason::MONITOR;
        case VMX_REASON_MWAIT:          return ExitReason::MWAIT;
        case VMX_REASON_GDTR_IDTR_ACCESS:
        case VMX_REASON_LDTR_TR_ACCESS: return ExitReason::DESCRIPTOR_TABLE;
        default:                        return ExitReason::UNKNOWN;
        }
    }

    const char* Name() const override { return "Intel VT-x (VMX)"; }
    hook::HookManager* Hook_Manager() override { return m_bHasEpt ? &m_oHooks : nullptr; }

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

        // v8 audit, Shapeshift TSC vendor parity: SCALE mode's software
        // path (Adjust_Tsc, in the RDTSC/RDTSCP exit cases) only ever runs
        // if those instructions actually exit. Setup_Vcpu only programs
        // VMCS_CTRL_TSC_MULTIPLIER_FULL for hardware scaling when
        // m_bHasTscScale is true; on a CPU without it, SCALE mode would
        // otherwise silently do nothing. AMD has no equivalent gap - its
        // Setup_Vcpu enables RDTSC interception unconditionally. Code 0 is
        // ANIMUS_INTERCEPT_RDTSC (see driver/ioctl.hpp and the kMap table
        // in the lazy intercept-toggle tail below); Set_Intercept() also
        // keeps m_u32InterceptOnMask in sync so a later, unrelated
        // Set_Intercept() call replaying that sticky mask on some other LP
        // doesn't clear this bit back off.
        if (rCfg.bActive && rCfg.eTscMode == spoof::TscMode::SCALE && !m_bHasTscScale)
            Set_Intercept(0, true);
    }

    void Enable_Cr_Write_Exit(u32 u32CrNum) override {
        if (u32CrNum == 0) m_bCr0WriteExit = true;
        else if (u32CrNum == 4) m_bCr4WriteExit = true;
        m_oCrDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    void Disable_Cr_Write_Exit(u32 u32CrNum) override {
        if (u32CrNum == 0) m_bCr0WriteExit = false;
        else if (u32CrNum == 4) m_bCr4WriteExit = false;
        m_oCrDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    void Enable_Desc_Table_Exit(u32 u32Reg) override {
        if (u32Reg > 3) return;
        InterlockedOr(reinterpret_cast<volatile long*>(
            const_cast<volatile u32*>(&m_u32DescExitMask)), 1 << u32Reg);
        m_oDescDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    void Disable_Desc_Table_Exit(u32 u32Reg) override {
        if (u32Reg > 3) return;
        InterlockedAnd(reinterpret_cast<volatile long*>(
            const_cast<volatile u32*>(&m_u32DescExitMask)), ~(1 << u32Reg));
        m_oDescDirty.Mark_All_Dirty(smp::Get_Lp_Count());
    }

    // m_aIoChanges is a persistent table keyed by port: a repeat Set/Clear
    // on the same port updates its existing slot instead of consuming a
    // new one, and the table is never drained to empty (see the lazy-apply
    // comment in the exit handler for why). Guarded by m_oIoQueueLock,
    // matching Set_Msr_Intercept's rationale - a plain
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

    // m_u32InterceptOnMask is a sticky absolute mask of which of the 9
    // controllable bits should currently be on - not a transient delta -
    // so any LP can replay it in full at any time (see the lazy-apply
    // comment in the exit handler).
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
        InterlockedExchange(reinterpret_cast<volatile long*>(&m_u32ImmediateExit), 1);
    }

    bool Has_Preemption_Timer() const override { return m_bHasPreemptTimer; }
    bool Has_Ept_Npt() const override { return m_bHasEpt; }
    bool Has_Desc_Table_Exit() const override { return m_bHasDescExit; }
    bool Has_Vpid_Asid() const override { return m_bHasVpid; }
    bool Has_Mbec() const override { return m_bHasMbec; }
    bool Has_Vmfunc() const override { return m_bHasVmfunc; }
    bool Has_Pml() const override { return m_bHasPml; }

    Status Enable_Pml() override {
        if (!m_bHasPml) return Status::NOT_SUPPORTED;
        if (m_bPmlActive) return Status::OK;
        if (m_oDirtyLog.Init() != Status::OK)
            return Status::OUT_OF_MEMORY;
        m_bPmlActive = true;
        m_oPmlDirty.Mark_All_Dirty(smp::Get_Lp_Count());
        ANIMUS_INFO("PML dirty logging enabled");
        return Status::OK;
    }

    Status Disable_Pml() override {
        if (!m_bPmlActive) return Status::OK;
        // the old code destroyed the software ring here,
        // racing an LP that had already read m_bPmlActive == true and was
        // inside DirtyLog::Record(). Clearing the flag is not a lifetime
        // guarantee - it is a plain store with no producers-in-flight
        // accounting, and Record()/Drain() take m_oLock while Destroy() did
        // not. Keep the ring allocated for the driver's lifetime instead:
        // disabling only stops new records (the hardware PML bit is cleared
        // per-LP by the lazy toggle above), and anything still in the ring
        // remains drainable. 32KB is a cheap price for not using freed
        // memory from a VM-exit handler.
        m_bPmlActive = false;
        m_oPmlDirty.Mark_All_Dirty(smp::Get_Lp_Count());
        ANIMUS_INFO("PML dirty logging disabled (ring retained)");
        return Status::OK;
    }

    u32 Drain_Dirty_Log(u64* pOut, u32 u32Max) override {
        return m_oDirtyLog.Drain(pOut, u32Max);
    }

    // v8 audit, PML resource-cleanup finding: Disable_Pml() deliberately
    // keeps the ring allocated for the driver's lifetime (see Disable_Pml's
    // comment), which only makes sense if something eventually frees it.
    // Animus::Stop() never did - called once, after every LP is disabled
    // and no producer can be mid-Record(), so no lock is needed here.
    void Destroy_Global_Resources() override {
        m_oDirtyLog.Destroy();
        m_oHooks.Destroy();
        m_oEpt.Release();
    }

    u32 Dirty_Log_Overflows() const override {
        return m_oDirtyLog.Overflow_Count();
    }

    // the previous design used a separate dirty flag and
    // count, each updated with its own InterlockedExchange. A producer
    // could append an entry and set the flag in the window between the
    // consumer's "take the count" and "clear the flag" steps - that
    // entry's dirty signal gets silently clobbered to 0 and is never
    // applied. Guarding both the count and the table under one spinlock
    // (held across copy-out on the consumer side, and upsert on the
    // producer side) makes the two inseparable: there is no window where
    // one side observes a torn state.
    //
    // m_aMsrChanges is a persistent, deduplicated table - Set/Clear upsert
    // their MSR's entry in place rather than appending - and is never
    // drained to empty, so every LP can independently replay the whole
    // table on its own next exit (see LpDirtyFlags / the lazy-apply
    // comment in the exit handler). A shared "claim and clear" dirty flag
    // would only ever reach the first LP to exit.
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

    // Add_Cpuid_Override (PASSIVE_LEVEL, via IOCTL) and
    // Filter_Cpuid_Override (every LP's VM-exit CPUID path, already at
    // DISPATCH_LEVEL) touched the same array/count with no synchronization.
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
        auto* pSelf = static_cast<VmxBackend*>(pCtx);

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

    // BSOD failsafe, this processor only (see IVirtualization::
    // Emergency_Devirtualize). Not Disable_On_Cpu: that does a cooperative
    // Asm_Vmcall() round-trip and Pool_Alloc/Free, neither safe mid-crash.
    void Emergency_Devirtualize() override {
        if (!(cpu::Read_Cr4() & CR4_VMXE))
            return;

        // Best-effort - if VMXE is set but we're not really in VMX root
        // operation, this faults. Accepted risk in an already-fatal path.
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
    }

private:
    // Upserts (adds, or updates in place if u16Port is already present)
    // one entry in the persistent I/O port override table. Caller must
    // hold m_oIoQueueLock. Returns false (silently, matching the previous
    // behavior) if the table is full and u16Port is new - Set/Clear are
    // void, so there's no Status to report OUT_OF_MEMORY through.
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

    // Same upsert as above, for the MSR intercept table. Caller must hold
    // m_oMsrQueueLock.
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

    u32     m_u32RevisionId = 0;
    bool    m_bTrueCtls     = false;
    bool    m_bHasSecondary = false;
    bool    m_bHasEpt       = false;
    bool    m_bHasVpid      = false;
    bool    m_bHasDescExit  = false;
    bool    m_bHasPml          = false;
    bool    m_bExecOnlyEpt     = false;
    bool    m_bHasPreemptTimer = false;
    bool    m_bHasMbec         = false;
    bool    m_bHasVmfunc       = false;
    bool    m_bHasTscScale     = false;
    volatile u32 m_u32ExceptionBitmap = 0;
    LpDirtyFlags m_oExBmpDirty;
    volatile u32 m_u32InterceptOnMask = 0;
    LpDirtyFlags m_oIntDirty;
    volatile u32 m_u32ImmediateExit   = 0;
    u64     m_u64Cr0BaseMask   = 0;
    u64     m_u64Cr4BaseMask   = 0;
    bool    m_bCr0WriteExit    = false;
    bool    m_bCr4WriteExit    = false;
    LpDirtyFlags m_oCrDirty;
    volatile u32 m_u32DescExitMask = 0;
    LpDirtyFlags m_oDescDirty;
    // One-instruction descriptor-table pass-through in progress: the
    // hardware bit is off and MTF is armed, so the lazy desc toggle at the
    // bottom of the exit handler must not re-set the bit mid-trampoline.
    volatile u32 m_u32DescTrampoline = 0;

    static constexpr u32 IO_CHANGE_QUEUE_SIZE = 16;
    struct IoChange { u16 u16Port; bool bSet; };
    IoChange     m_aIoChanges[IO_CHANGE_QUEUE_SIZE] = {};
    KSPIN_LOCK   m_oIoQueueLock = {};
    u32          m_u32IoChangeCount = 0;  // guarded by m_oIoQueueLock
    LpDirtyFlags m_oIoDirty;

    bool         m_bSyscallHookActive = false;
    LpDirtyFlags m_oSyscallHookDirty;

    addr::CachedAddrWidth m_oAddrWidth = {};
    EptSlat              m_oEpt;
    filter::CpuidFilter  m_oCpuid;
    hook::HookManager    m_oHooks;
    spoof::Shapeshift    m_oShape;
    dirty::DirtyLog      m_oDirtyLog;
    volatile bool         m_bPmlActive = false;
    LpDirtyFlags         m_oPmlDirty;

    static constexpr u32 MSR_CHANGE_QUEUE_SIZE = 16;
    struct MsrChange { u32 u32Msr; bool bRead; bool bWrite; bool bSet; };
    MsrChange   m_aMsrChanges[MSR_CHANGE_QUEUE_SIZE] = {};
    KSPIN_LOCK m_oMsrQueueLock = {};
    u32        m_u32MsrChangeCount = 0;  // guarded by m_oMsrQueueLock
    LpDirtyFlags m_oMsrDirty;
    KSPIN_LOCK m_oCpuidLock     = {};

    static constexpr u32 CPUID_OVERRIDE_MAX = 16;
    CpuidOverride m_aCpuidOverrides[CPUID_OVERRIDE_MAX] = {};
    u32           m_u32CpuidOverrideCount = 0;
};

// -----------------------------------------------------------------------
// VMX exit handler body - called from Handle_Vmx_Exit below, which owns the
// IRQL raise/lower so every early return is covered.
// -----------------------------------------------------------------------
static bool Handle_Vmx_Exit_Body(VmxState* pState) {
    u64 u64Reason = 0;
    __vmx_vmread(VMCS_RO_EXIT_REASON, &u64Reason);
    const u32 u32Reason = static_cast<u32>(u64Reason) & VMX_EXIT_REASON_MASK;

    // Snapshot guest registers into Vcpu for IOCTL_GET_TRAP_FRAME.
    if (pState->pVcpu) {
        auto& v = *pState->pVcpu;
        v.u64LastRax = pState->aGuestGprs[0];  v.u64LastRcx = pState->aGuestGprs[1];
        v.u64LastRdx = pState->aGuestGprs[2];  v.u64LastRbx = pState->aGuestGprs[3];
        v.u64LastRsp = pState->u64GuestRsp;     v.u64LastRbp = pState->aGuestGprs[5];
        v.u64LastRsi = pState->aGuestGprs[6];   v.u64LastRdi = pState->aGuestGprs[7];
        v.u64LastR8  = pState->aGuestGprs[8];   v.u64LastR9  = pState->aGuestGprs[9];
        v.u64LastR10 = pState->aGuestGprs[10];  v.u64LastR11 = pState->aGuestGprs[11];
        v.u64LastR12 = pState->aGuestGprs[12];  v.u64LastR13 = pState->aGuestGprs[13];
        v.u64LastR14 = pState->aGuestGprs[14];  v.u64LastR15 = pState->aGuestGprs[15];
        v.u64LastRip = pState->u64GuestRip;     v.u64LastRflags = pState->u64GuestRflags;
        u64 u64Tmp = 0;
        __vmx_vmread(VMCS_GUEST_CS_SEL, &u64Tmp); v.u16LastCs = static_cast<u16>(u64Tmp);
        __vmx_vmread(VMCS_GUEST_SS_SEL, &u64Tmp); v.u16LastSs = static_cast<u16>(u64Tmp);
        __vmx_vmread(VMCS_GUEST_DS_SEL, &u64Tmp); v.u16LastDs = static_cast<u16>(u64Tmp);
        __vmx_vmread(VMCS_GUEST_ES_SEL, &u64Tmp); v.u16LastEs = static_cast<u16>(u64Tmp);
        __vmx_vmread(VMCS_GUEST_FS_SEL, &u64Tmp); v.u16LastFs = static_cast<u16>(u64Tmp);
        __vmx_vmread(VMCS_GUEST_GS_SEL, &u64Tmp); v.u16LastGs = static_cast<u16>(u64Tmp);
        __vmx_vmread(VMCS_GUEST_CR3, &v.u64LastCr3);
        __vmx_vmread(VMCS_GUEST_DR7, &v.u64LastDr7);
        v.u64LastDr0 = __readdr(0); v.u64LastDr1 = __readdr(1);
        v.u64LastDr2 = __readdr(2); v.u64LastDr3 = __readdr(3);
        v.u64LastDr6 = __readdr(6);
        __vmx_vmread(VMCS_GUEST_IA32_DEBUGCTL, &v.u64LastDebugCtl);
        __vmx_vmread(VMCS_GUEST_GS_BASE, &v.u64LastGsBase);
        __vmx_vmread(VMCS_GUEST_FS_BASE, &v.u64LastFsBase);
    }

    // IRQL is raised by Handle_Vmx_Exit(), which also restores it on every
    // return path - including the ~60 early returns in this function. See
    // the wrapper below: doing it here is what allowed a return to resume
    // the guest with the host LP still at DISPATCH_LEVEL.

    // Debugger halt-check: if Break_All() was issued, spin here until
    // Continue_All() releases us. While spinning, execute any dispatched
    // tasks (MSR bitmap changes, exception bitmap updates, single-step
    // arming).
    //
    // Pulled into a lambda so the #DB single-step completion handler
    // further down (inside the per-reason switch) can re-enter the same
    // spin after re-arming u32Halted, instead of returning through
    // Handle_Vmx_Exit and letting the guest run past the stepped
    // instruction before the next natural VM-exit notices the flag.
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
                    // this previously called INVVPID,
                    // which invalidates VPID-tagged linear/combined
                    // mappings and does nothing to EPT-derived GPA->HPA
                    // translations. INVEPT is the correct instruction;
                    // ISlat::Invalidate() issues it via Asm_Invept.
                    if (pState->pVcpu->pSlat)
                        pState->pVcpu->pSlat->Invalidate();
                    break;
                case debug::HaltedTask::SINGLE_STEP: {
                    // Arm RFLAGS.TF and release this LP for exactly one
                    // guest instruction; the #DB handler below catches
                    // the resulting trap and re-halts. Force VECTOR_DB
                    // into the exception bitmap for the duration if it
                    // wasn't already there - without it the TF trap
                    // never reaches us as a VM-exit at all.
                    u64 u64Rflags = 0;
                    __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
                    __vmx_vmwrite(VMCS_GUEST_RFLAGS, u64Rflags | (1ull << 8));
                    const u32 u32Bitmap = pState->pBackend->Get_Exception_Bitmap();
                    pState->pVcpu->bSingleStepDbWasEnabled =
                        (u32Bitmap & (1u << event::VECTOR_DB)) != 0;
                    if (!pState->pVcpu->bSingleStepDbWasEnabled)
                        pState->pBackend->Set_Exception_Bitmap(u32Bitmap | (1u << event::VECTOR_DB));
                    pState->pVcpu->bSingleStepPending = true;
                    debug::Debug_Ctrl().Continue_One(pState->pVcpu->u32Index);
                    break;
                }
                default:
                    break;
                }
                debug::Debug_Ctrl().Complete_Task(pState->pVcpu->u32Index);
            }
            // if the control processor never
            // calls IOCTL_DEBUG_CONTINUE (crashed, forgot, or itself
            // got stuck), this LP self-resumes after HALT_TIMEOUT_100NS
            // instead of spinning forever. Does not touch m_u32Broken -
            // other LPs and the "is broken" status are unaffected.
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
    switch (u32Reason) {

    case VMX_REASON_CPUID: {
        const u32 u32Leaf    = static_cast<u32>(pState->aGuestGprs[0]);
        const u32 u32Subleaf = static_cast<u32>(pState->aGuestGprs[1]);
        int regs[4] = {};
        __cpuidex(regs, static_cast<int>(u32Leaf), static_cast<int>(u32Subleaf));

        if (pState->pVcpu)
            spoof::Timing_Jitter().Handle_Cpuid(pState->pVcpu->oJitterState);

        // Process finder: CPUID is a frequent, low-overhead point to
        // resolve a tracked PID's CR3 (early-outs immediately once
        // nothing is left to resolve - see ProcessTrack::Observe_Current).
        u64 u64Cr3ForTrack = 0;
        __vmx_vmread(VMCS_GUEST_CR3, &u64Cr3ForTrack);
        process::Process_Track().Observe_Current(u64Cr3ForTrack);

        // Optional evade (bypass): when an armed bypass target issues its
        // caller-configured activation leaf, arm the caller-registered fake
        // identity through the backend override list (PID-scoped via the
        // process finder) - the machine-identity trick the caller opted into.
        u64 u64ArmPid = 0;
        if (evade::Evade().Should_Arm(u32Leaf, u64Cr3ForTrack, &u64ArmPid)) {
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

        // Optional SMBIOS/WMI identity layer: one-shot caller-configured
        // patch of the guest's SMBIOS Type 1 strings, gated on the caller's
        // activation leaf (0 = any CPUID) and PID scope. The module owns the
        // one-shot state, so a persistent failure cannot rescan the BIOS
        // window on every later exit.
        u64 u64SmbiosPid = 0;
        if (spoof::SmbiosWmi().Should_Arm(u32Leaf, u64Cr3ForTrack, &u64SmbiosPid))
            (void)spoof::SmbiosWmi().Arm_Hardware_Identity(u64Cr3ForTrack, u64SmbiosPid);

        filter::CpuidResult oCr = {
            static_cast<u32>(regs[0]), static_cast<u32>(regs[1]),
            static_cast<u32>(regs[2]), static_cast<u32>(regs[3])
        };
        // Debuggee transparency: when enabled, the full hypervisor-reserved
        // leaf range (0x40000000-0x400000FF) reports as absent rather than
        // through the normal per-leaf filter chain, which has no slot for
        // 256 individual leaf entries. Takes priority over the normal
        // filter chain (including the self-identifying vendor string).
        bool bHvRangeHandled = pState->pShapeshift &&
            pState->pShapeshift->Handle_Hv_Leaf_Range(u32Leaf, oCr);
        if (!bHvRangeHandled && pState->pCpuidFilter)
            pState->pCpuidFilter->Apply(u32Leaf, u32Subleaf, oCr, u64Cr3ForTrack);

        pState->aGuestGprs[0] = oCr.u32Eax;
        pState->aGuestGprs[3] = oCr.u32Ebx;
        pState->aGuestGprs[1] = oCr.u32Ecx;
        pState->aGuestGprs[2] = oCr.u32Edx;

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_RDMSR: {
        const u32 u32Ecx = static_cast<u32>(pState->aGuestGprs[1]);
        // Range validation: MSR addresses outside the architectural ranges
        // produce #GP(0) on real hardware.
        if (u32Ecx > 0x00001FFF && u32Ecx < 0xC0000000) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        if (u32Ecx > 0xC0001FFF && u32Ecx < 0xC0010000) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        // VMCS guest-state field redirection: these MSRs are stored as
        // VMCS fields, not in hardware, while we're in VMX root mode.
        u64 u64Val;
        if (u32Ecx == x86::IA32_EFER) {
            // Report the guest's intended EFER (keeps SCE as the guest
            // set it), not the hooked value in the VMCS field.
            u64Val = pState->pVcpu->u64GuestEferShadow;
        } else if (u32Ecx == x86::IA32_SYSENTER_CS) {
            __vmx_vmread(VMCS_GUEST_SYSENTER_CS, &u64Val);
        } else if (u32Ecx == x86::IA32_SYSENTER_ESP) {
            __vmx_vmread(VMCS_GUEST_SYSENTER_ESP, &u64Val);
        } else if (u32Ecx == x86::IA32_SYSENTER_EIP) {
            __vmx_vmread(VMCS_GUEST_SYSENTER_EIP, &u64Val);
        } else if (u32Ecx == x86::IA32_FS_BASE) {
            __vmx_vmread(VMCS_GUEST_FS_BASE, &u64Val);
        } else if (u32Ecx == x86::IA32_GS_BASE) {
            __vmx_vmread(VMCS_GUEST_GS_BASE, &u64Val);
        } else if (u32Ecx == x86::IA32_FEATURE_CONTROL) {
            u64Val = cpu::Read_Msr(u32Ecx);
        } else {
            u64Val = cpu::Read_Msr(u32Ecx);
        }
        pState->aGuestGprs[0] = u64Val & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Val >> 32;

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_WRMSR: {
        const u32 u32Ecx = static_cast<u32>(pState->aGuestGprs[1]);
        const u64 u64Val = (pState->aGuestGprs[0] & 0xFFFFFFFF) |
                           (pState->aGuestGprs[2] << 32);
        // Range validation.
        if (u32Ecx > 0x00001FFF && u32Ecx < 0xC0000000) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        if (u32Ecx > 0xC0001FFF && u32Ecx < 0xC0010000) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        // Canonicality check for address-valued MSRs (width-aware).
        if (u32Ecx == x86::IA32_LSTAR || u32Ecx == x86::IA32_CSTAR ||
            u32Ecx == x86::IA32_FS_BASE || u32Ecx == x86::IA32_GS_BASE ||
            u32Ecx == x86::IA32_KERNEL_GS_BASE ||
            u32Ecx == x86::IA32_SYSENTER_EIP || u32Ecx == x86::IA32_SYSENTER_ESP) {
            if (!pState->pBackend->m_oAddrWidth.Is_Canonical(u64Val)) {
                event::Vmx_Inject_Gp(0);
                return true;
            }
        }
        // Protect IA32_FEATURE_CONTROL from guest writes.
        if (u32Ecx == x86::IA32_FEATURE_CONTROL) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        // VMCS guest-state field redirection for writes.
        if (u32Ecx == x86::IA32_EFER) {
            u64 u64CurEfer = 0;
            __vmx_vmread(VMCS_GUEST_IA32_EFER_FULL, &u64CurEfer);
            u64 u64NewEfer = u64Val;
            u64NewEfer = (u64NewEfer & ~(x86::EFER_LMA)) |
                         (u64CurEfer & x86::EFER_LMA);
            // The guest's intended view, with the CPU-managed LMA bit
            // preserved. SCE is recorded as the guest wrote it so a guest
            // RDMSR of EFER cannot see the syscall hook's footprint.
            pState->pVcpu->u64GuestEferShadow = u64NewEfer;
            // Keep SCE forced off while the syscall hook is active - same
            // reason LMA is forced to the CPU-managed value just above:
            // the guest's own write must not silently disable our hook.
            if (pState->pBackend->Is_Syscall_Hook_Active())
                u64NewEfer &= ~x86::EFER_SCE;
            __vmx_vmwrite(VMCS_GUEST_IA32_EFER_FULL, u64NewEfer);
        } else if (u32Ecx == x86::IA32_SYSENTER_CS) {
            __vmx_vmwrite(VMCS_GUEST_SYSENTER_CS, u64Val);
        } else if (u32Ecx == x86::IA32_SYSENTER_ESP) {
            __vmx_vmwrite(VMCS_GUEST_SYSENTER_ESP, u64Val);
        } else if (u32Ecx == x86::IA32_SYSENTER_EIP) {
            __vmx_vmwrite(VMCS_GUEST_SYSENTER_EIP, u64Val);
        } else if (u32Ecx == x86::IA32_FS_BASE) {
            __vmx_vmwrite(VMCS_GUEST_FS_BASE, u64Val);
        } else if (u32Ecx == x86::IA32_GS_BASE) {
            __vmx_vmwrite(VMCS_GUEST_GS_BASE, u64Val);
        } else {
            cpu::Write_Msr(u32Ecx, u64Val);
        }

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_VMCALL: {
        const u64 u64Key = pState->aGuestGprs[1];   // RCX
        if (u64Key == hcall::HYPERCALL_KEY) {
            // Reject from non-ring-0: VMCALL exits unconditionally regardless
            // of CPL, so any user-mode process could issue one.
            u64 u64SsAr = 0;
            __vmx_vmread(VMCS_GUEST_SS_AR, &u64SsAr);
            if (((u64SsAr >> 5) & 3) != 0) {
                event::Vmx_Inject_Ud();
                u64 u64Rip = 0, u64Len = 0;
                __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
                __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
                __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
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
                __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
                u64 u64Len = 0;
                __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
                pState->u64GuestRip += u64Len;
                __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
                __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
                __vmx_off();
                cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
                pState->u64ExitVm = 1;
                return false;
            }
            pState->aGuestGprs[0] = u64Result;  // RAX = result
            u64 u64Rip = 0, u64Len = 0;
            __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
            __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
            __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
            return true;
        }
        // Unrecognised key -> legacy teardown path.
        __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
        u64 u64Len = 0;
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        pState->u64GuestRip += u64Len;
        __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
        __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        pState->u64ExitVm = 1;
        return false;
    }

    case VMX_REASON_VMCLEAR:
    case VMX_REASON_VMLAUNCH:
    case VMX_REASON_VMPTRLD:
    case VMX_REASON_VMPTRST:
    case VMX_REASON_VMREAD:
    case VMX_REASON_VMRESUME:
    case VMX_REASON_VMWRITE:
    case VMX_REASON_VMXOFF:
    case VMX_REASON_VMXON:
    case VMX_REASON_INVEPT:
    case VMX_REASON_INVVPID:
    case VMX_REASON_GETSEC:
        event::Vmx_Inject_Ud();
        return true;

    case VMX_REASON_INT_WINDOW: {
        // Interrupt window opened: clear the interrupt-window exiting bit.
        u64 u64Proc = 0;
        __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
        __vmx_vmwrite(VMCS_CTRL_CPU_BASED, u64Proc & ~(1ull << 2));
        return true;
    }

    case VMX_REASON_GDTR_IDTR_ACCESS:
    case VMX_REASON_LDTR_TR_ACCESS: {
        // Descriptor table access (SGDT/SIDT/LGDT/LIDT/SLDT/STR/LLDT/LTR).
        //
        // With the IDT guard active the instruction must not be skipped: a
        // skipped SIDT/SGDT would return no data and a skipped LGDT/LIDT
        // would silently discard the load. Execute it natively for exactly
        // one instruction by clearing the secondary-control bit and arming
        // MTF; the MTF handler re-arms the bit. LIDT additionally feeds the
        // guard's allow/log/deny policy, and its completion re-snapshots the
        // IDTR the guest installed.
        if (pState->pVcpu && idt::Idt_Guard().Is_Enabled()) {
            bool bExecute = true;
            if (u32Reason == VMX_REASON_GDTR_IDTR_ACCESS) {
                u64 u64Info = 0;
                __vmx_vmread(VMCS_RO_INSTR_INFO, &u64Info);
                // GDTR/IDTR instruction identity: 0 SGDT, 1 SIDT,
                // 2 LGDT, 3 LIDT.
                const u32 u32Identity =
                    static_cast<u32>((u64Info >> 28) & 0x3u);
                if (u32Identity == 3) {   // LIDT
                    u64 u64Cr3 = 0;
                    __vmx_vmread(VMCS_GUEST_CR3, &u64Cr3);
                    const idt::LidtDecision eDecision =
                        idt::Idt_Guard().Decide_Lidt(u64Cr3);
                    if (eDecision == idt::LidtDecision::DENY) {
                        // #GP with RIP unchanged, exactly like a LIDT that
                        // faulted on the operand.
                        event::Vmx_Inject_Gp();
                        return true;
                    }
                    bExecute = (eDecision == idt::LidtDecision::EXECUTE);
                }
            }
            if (bExecute) {
                u64 u64Sec = 0;
                u64 u64Proc = 0;
                __vmx_vmread(VMCS_CTRL_CPU_BASED2, &u64Sec);
                __vmx_vmwrite(VMCS_CTRL_CPU_BASED2,
                              u64Sec & ~(1ull << 2));
                __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
                __vmx_vmwrite(VMCS_CTRL_CPU_BASED,
                              u64Proc | (1ull << 27));   // MTF
                InterlockedExchange(reinterpret_cast<volatile long*>(
                    const_cast<volatile u32*>(
                        &pState->pBackend->m_u32DescTrampoline)), 1);
                return true;
            }
        }
        // Guard disabled (or no decision): preserve the debugger's existing
        // skip behaviour for a descriptor-table intercept.
        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_IO_SMI:
    case VMX_REASON_SMI:
        return true;

    case VMX_REASON_EXTERNAL_INT: {
        u64 u64IntInfo = 0;
        __vmx_vmread(VMCS_RO_EXIT_INTR_INFO, &u64IntInfo);
        if (u64IntInfo & (1ull << 31))
            __vmx_vmwrite(VMCS_CTRL_VMENTRY_INTR_INFO, u64IntInfo);
        return true;
    }

    case VMX_REASON_NMI_WINDOW: {
        // NMI window opened: guest has unblocked NMIs (IRET executed).
        // Inject the deferred NMI and disable the window-exiting bit.
        event::Vmx_Inject(2, event::EVENT_NMI);
        u64 u64Proc = 0;
        __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
        __vmx_vmwrite(VMCS_CTRL_CPU_BASED, u64Proc & ~(1ull << 22));
        return true;
    }

    case VMX_REASON_EXCEPTION_NMI: {
        u64 u64IntInfo = 0;
        __vmx_vmread(VMCS_RO_EXIT_INTR_INFO, &u64IntInfo);
        if (u64IntInfo & (1ull << 31)) {
            const u32 u32Type   = (static_cast<u32>(u64IntInfo) >> 8) & 0x7;
            const u32 u32Vector = static_cast<u32>(u64IntInfo) & 0xFF;

            // EFER.SCE syscall hook: a #UD hardware exception while the
            // hook is active MIGHT be a trapped SYSCALL (the only
            // documented reason SYSCALL itself raises #UD is EFER.SCE=0,
            // which we forced) - or it might be a genuinely invalid
            // opcode the guest executed for an unrelated reason. Peek the
            // actual bytes at RIP to tell the two apart before assuming
            // either way; a wrong guess here would corrupt guest state.
            if (u32Type == 3 && u32Vector == event::VECTOR_UD &&
                pState->pBackend->Is_Syscall_Hook_Active()) {
                u64 u64Cr3 = 0, u64Rip = 0;
                __vmx_vmread(VMCS_GUEST_CR3, &u64Cr3);
                __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
                u8 au8Op[3] = {};
                if (mem::Peek_Guest_Opcode(u64Cr3, u64Rip, au8Op, 3)) {
                    if (au8Op[0] == 0x0F && au8Op[1] == 0x05) {
                        u64 u64Rflags = 0;
                        __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
                        // Optional evade (bypass): a caller-configured bypass
                        // magic in the guest's first syscall argument marks a
                        // bypass-eligible event for an in-scope process. Captured
                        // before the emulation overwrites RCX.
                        const u64 u64MagicEvade = pState->aGuestGprs[1];
                        const auto oRes = emulate::Emulate_Syscall(u64Rip, 2, u64Rflags);

                        __vmx_vmwrite(VMCS_GUEST_RIP, oRes.u64Rip);
                        __vmx_vmwrite(VMCS_GUEST_RFLAGS, oRes.u64Rflags);
                        pState->aGuestGprs[1]  = oRes.u64Rcx;   // RCX
                        pState->aGuestGprs[11] = oRes.u64R11;   // R11
                        __vmx_vmwrite(VMCS_GUEST_CS_SELECTOR, oRes.oCs.u16Sel);
                        __vmx_vmwrite(VMCS_GUEST_CS_BASE, oRes.oCs.u64Base);
                        __vmx_vmwrite(VMCS_GUEST_CS_LIMIT, oRes.oCs.u32Limit);
                        __vmx_vmwrite(VMCS_GUEST_CS_AR, oRes.oCs.u16Attr);
                        __vmx_vmwrite(VMCS_GUEST_SS_SELECTOR, oRes.oSs.u16Sel);
                        __vmx_vmwrite(VMCS_GUEST_SS_BASE, oRes.oSs.u64Base);
                        __vmx_vmwrite(VMCS_GUEST_SS_LIMIT, oRes.oSs.u32Limit);
                        __vmx_vmwrite(VMCS_GUEST_SS_AR, oRes.oSs.u16Attr);

                        const u64 u64SyscallNum = pState->aGuestGprs[0];   // RAX = syscall number
                        emulate::Syscall_Log().Record({
                            u64SyscallNum,
                            u64Rip,
                            reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess())),
                            pState->pVcpu->u32Index,
                            0
                        });

                        // Optional evade (bypass): a caller-configured bypass
                        // magic in the guest's first syscall argument marks a
                        // bypass-eligible event for an in-scope process.
                        u64 u64ArmPid = 0;
                        if (evade::Evade().Should_Hijack(u64MagicEvade, u64Cr3, &u64ArmPid)) {
                            evade::Evade().Record_Hijack();
                        }

                        // After-scrub: a scrubbed syscall is now owed an output
                        // scrub on the return path - the kernel will hand back
                        // through SYSRET, which we emulate with RFLAGS.TF forced
                        // (below), and the resulting #DB lands here.
                        const u64 u64Pid = reinterpret_cast<u64>(PsGetProcessId(PsGetCurrentProcess()));
                        const u64 u64Tid = reinterpret_cast<u64>(PsGetCurrentThreadId());
                        if (emulate::After_Scrub().Should_Arm(u64SyscallNum, u64Pid, u64Tid)) {
                            emulate::AfterScrubPending oPending;
                            oPending.bArmed      = true;
                            oPending.u64SyscallNum = u64SyscallNum;
                            oPending.u64OutPtr   = pState->aGuestGprs[2];  // RDX = caller output buffer
                            oPending.u64OutLen   = pState->aGuestGprs[8];  // R8  = caller output length
                            oPending.u64Arg0     = pState->aGuestGprs[10]; // R10 = syscall's own arg0
                            oPending.u64Cr3      = u64Cr3;
                            oPending.u64Pid      = u64Pid;
                            oPending.u64Tid      = u64Tid;
                            oPending.u32CoreId   = pState->pVcpu->u32Index;
                            emulate::After_Scrub().Arm(*pState->pVcpu, oPending);
                        }
                        return true;
                    }
                    if (au8Op[0] == 0x48 && au8Op[1] == 0x0F && au8Op[2] == 0x07) {
                        // SYSRET (48 0F 07) with SCE forced off by the hook: the
                        // kernel's return out of the emulated syscall. Emulate it
                        // with RFLAGS.TF forced to 1 so the first user instruction
                        // raises #DB - that is where the after-scrub scrub runs
                        // after-scrub path
                        const u64 u64R11 = pState->aGuestGprs[11];
                        const u64 u64Rcx = pState->aGuestGprs[1];
                        const auto oRes = emulate::Emulate_Sysret(u64Rcx, u64R11, true);

                        __vmx_vmwrite(VMCS_GUEST_RIP, oRes.u64Rip);
                        __vmx_vmwrite(VMCS_GUEST_RFLAGS, oRes.u64Rflags);
                        __vmx_vmwrite(VMCS_GUEST_CS_SELECTOR, oRes.oCs.u16Sel);
                        __vmx_vmwrite(VMCS_GUEST_CS_BASE, oRes.oCs.u64Base);
                        __vmx_vmwrite(VMCS_GUEST_CS_LIMIT, oRes.oCs.u32Limit);
                        __vmx_vmwrite(VMCS_GUEST_CS_AR, oRes.oCs.u16Attr);
                        __vmx_vmwrite(VMCS_GUEST_SS_SELECTOR, oRes.oSs.u16Sel);
                        __vmx_vmwrite(VMCS_GUEST_SS_BASE, oRes.oSs.u64Base);
                        __vmx_vmwrite(VMCS_GUEST_SS_LIMIT, oRes.oSs.u32Limit);
                        __vmx_vmwrite(VMCS_GUEST_SS_AR, oRes.oSs.u16Attr);
                        return true;
                    }
                }
                // Not our hook's SYSCALL/SYSRET - fall through, inject #UD as normal.
            }

            if (u32Vector == event::VECTOR_DB && pState->pVcpu) {
                // IOCTL_SINGLE_STEP / GDB 's': this is our own TF trap, not
                // the guest's. Clear TF, restore the exception bitmap if we
                // forced VECTOR_DB on for the step, re-halt immediately (via
                // Spin_While_Halted, not just setting u32Halted - the flag
                // alone wouldn't take effect until the next unrelated
                // VM-exit, letting the guest run past the stepped
                // instruction), and report the stop before resuming.
                if (pState->pVcpu->bSingleStepPending) {
                    pState->pVcpu->bSingleStepPending = false;
                    u64 u64Rflags = 0;
                    __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
                    __vmx_vmwrite(VMCS_GUEST_RFLAGS, u64Rflags & ~(1ull << 8));
                    if (!pState->pVcpu->bSingleStepDbWasEnabled) {
                        const u32 u32Bitmap = pState->pBackend->Get_Exception_Bitmap();
                        pState->pBackend->Set_Exception_Bitmap(u32Bitmap & ~(1u << event::VECTOR_DB));
                    }
                    u64 u64RipNow = 0, u64Cr3Now = 0;
                    __vmx_vmread(VMCS_GUEST_RIP, &u64RipNow);
                    __vmx_vmread(VMCS_GUEST_CR3, &u64Cr3Now);
                    if (pDbg) {
                        pDbg->u64HaltStartTick = KeQueryInterruptTime();
                        InterlockedExchange(reinterpret_cast<volatile long*>(
                            const_cast<volatile u32*>(&pDbg->u32Halted)), 1);
                        debug::Debug_Ctrl().Report_Stop(pState->pVcpu->u32Index,
                                                         debug::StopReason::SINGLE_STEP,
                                                         u64RipNow, u64Cr3Now);
                        Spin_While_Halted();
                    }
                    return true;
                }

                // Debuggee transparency: the EFER.SCE hook emulated the SYSCALL
                // and forced RFLAGS.TF on the emulated SYSRET, so a #DB here is the
                // first-user-instruction single step of the after-scrub return
                // path. Scrub when the armed context is owed one for this thread.
                const u64 u64Tid = reinterpret_cast<u64>(PsGetCurrentThreadId());
                if (emulate::After_Scrub().Should_Scrub(*pState->pVcpu, u64Tid)) {
                    (void)emulate::After_Scrub().Scrub(*pState->pVcpu);
                    u64 u64Rflags = 0;
                    __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
                    __vmx_vmwrite(VMCS_GUEST_RFLAGS, u64Rflags & ~(1ull << 8));
                    return true;
                }

                // Conditional hardware breakpoints: a DR0-3 match reports
                // its slot in DR6 bits 0-3 (Intel SDM Vol 3B 17.2.6). For
                // every matched slot that has a condition (vcpu.hpp's
                // HwBreakpoint::acCondition), evaluate it against this
                // exit's register snapshot; suppress the #DB entirely
                // (clear the matched DR6 bits, resume, guest sees nothing)
                // only when every matched slot's condition evaluates
                // false. An unconditioned match, or a condition that
                // fails to parse, always lets the #DB through - fail
                // open, not a silently-dead breakpoint from a typo.
                u64 u64Dr6ForBp = __readdr(6);
                if (u64Dr6ForBp & 0xFull) {
                    // Two audit fixes live here. (1) A DR6 match for a slot
                    // that is not one of our enabled breakpoints is not ours
                    // to swallow: with bAnyUnsuppressed left false, the old
                    // code cleared DR6 and returned, dropping a real
                    // guest/debugger #DB whenever our table had no enabled
                    // match. bAnyMatchedEnabled separates "we evaluated every
                    // match and all failed" (suppress) from "nothing here was
                    // ours" (deliver). (2) bEnabled / bHasCondition /
                    // acCondition were read while an IOCTL thread at
                    // PASSIVE_LEVEL could be rewriting them; snapshot the
                    // table once under oHwBpLock and evaluate the copy -
                    // Evaluate() must not run holding a spinlock.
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

                        u64 u64RipForBp = 0, u64RflagsForBp = 0, u64RspForBp = 0;
                        __vmx_vmread(VMCS_GUEST_RIP, &u64RipForBp);
                        __vmx_vmread(VMCS_GUEST_RFLAGS, &u64RflagsForBp);
                        __vmx_vmread(VMCS_GUEST_RSP, &u64RspForBp);
                        script::ExprVar aVars[script::ANIMUS_EXPR_REG_COUNT];
                        script::Fill_Register_Vars(aVars,
                            pState->aGuestGprs[0], pState->aGuestGprs[3],
                            pState->aGuestGprs[1], pState->aGuestGprs[2],
                            pState->aGuestGprs[6], pState->aGuestGprs[7],
                            pState->aGuestGprs[5], u64RspForBp,
                            pState->aGuestGprs[8], pState->aGuestGprs[9],
                            pState->aGuestGprs[10], pState->aGuestGprs[11],
                            pState->aGuestGprs[12], pState->aGuestGprs[13],
                            pState->aGuestGprs[14], pState->aGuestGprs[15],
                            u64RipForBp, u64RflagsForBp);
                        const auto oCondRes = script::Evaluate(
                            bp.acCondition, aVars, script::ANIMUS_EXPR_REG_COUNT);
                        if (!oCondRes.bValid || oCondRes.u64Value != 0)
                            bAnyUnsuppressed = true;
                    }
                    if (bAnyMatchedEnabled && !bAnyUnsuppressed) {
                        __writedr(6, u64Dr6ForBp & ~0xFull);
                        return true;
                    }
                }
            }

            if (u32Type == 2) {
                // NMI: enable NMI-window exiting so we can re-inject after the
                // guest unblocks NMIs (when guest IRET executes). This is the
                // HyperPlatform/barevisor pattern for safe NMI delivery.
                u64 u64Proc = 0;
                __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
                __vmx_vmwrite(VMCS_CTRL_CPU_BASED, u64Proc | (1u << 22));
            } else {
                __vmx_vmwrite(VMCS_CTRL_VMENTRY_INTR_INFO, u64IntInfo);
                if (u64IntInfo & (1ull << 11)) {
                    u64 u64ErrCode = 0;
                    __vmx_vmread(VMCS_RO_EXIT_INTR_ERRCODE, &u64ErrCode);
                    __vmx_vmwrite(VMCS_CTRL_VMENTRY_EXCEPTION_ERRCODE,
                                  u64ErrCode);
                }
            }
        }
        return true;
    }

    case VMX_REASON_TRIPLE_FAULT:
        ANIMUS_ERR("VMX triple fault");
        __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
        __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
        __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        pState->u64ExitVm = 1;
        return false;

    case VMX_REASON_EPT_VIOLATION: {
        u64 u64Qual = 0, u64Gpa = 0, u64Rip = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Qual);
        __vmx_vmread(VMCS_RO_GUEST_PHYSICAL_ADDR, &u64Gpa);
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);

        if (pState->pHookManager) {
            hook::ViolationInfo oVi = {};
            oVi.paFault  = static_cast<Paddr>(u64Gpa);
            oVi.u64Rip   = u64Rip;
            oVi.bRead    = !!(u64Qual & 1);
            oVi.bWrite   = !!(u64Qual & 2);
            oVi.bExecute = !!(u64Qual & 4);
            // CS.RPL == CPL on x86-64, always - architectural guarantee,
            // not a heuristic. Only HookKind::MBEC_* consults this.
            u64 u64Cs = 0;
            __vmx_vmread(VMCS_GUEST_CS_SEL, &u64Cs);
            oVi.bUserMode = (u64Cs & 0x3) == 3;

            if (pState->pHookManager->Handle_Violation(oVi, *pState->pVcpu)) {
                // ACTION_DENY: hook.cpp has no VMCS to inject into, so it
                // only raised the request (4).
                if (pState->pVcpu->bPendingGpInject) {
                    pState->pVcpu->bPendingGpInject = false;
                    event::Vmx_Inject_Gp(0);
                }
                // Only arm the MTF single-step restore when a restore is
                // actually pending (u32MtfPending != ~0u) - the shadow-
                // execute and ACTION_DENY/LOG_ONLY-via-allow paths above
                // don't need it, and arming it anyway risks a spurious
                // #DB once #GP delivery reaches the guest's handler.
                if (pState->pVcpu->u32MtfPending != ~0u) {
                    u64 u64Proc = 0;
                    __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
                    __vmx_vmwrite(VMCS_CTRL_CPU_BASED, u64Proc | (1u << 27));
                }
                return true;
            }
        }

        ANIMUS_ERR("EPT violation at GPA 0x%llx (qual=0x%llx)", u64Gpa, u64Qual);
        __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
        __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
        __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        pState->u64ExitVm = 1;
        return false;
    }

    case VMX_REASON_EPT_MISCONFIG: {
        u64 u64Gpa = 0;
        __vmx_vmread(VMCS_RO_GUEST_PHYSICAL_ADDR, &u64Gpa);
        ANIMUS_ERR("EPT misconfig at GPA 0x%llx", u64Gpa);
        __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
        __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
        __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        pState->u64ExitVm = 1;
        return false;
    }

    case VMX_REASON_PML_FULL: {
        // m_bPmlActive guard only decides whether to Record() - a PML_FULL
        // exit can land on an LP whose lazy disable toggle (m_oPmlDirty)
        // hasn't applied yet, where the ring may already be gone. The index
        // reset below is NOT gated on it (v8 audit, PML critical finding):
        // this LP's VMCS still has hardware PML live with the index stuck
        // at 0xFFFF regardless of the software flag, and the common tail's
        // lazy-disable block only clears the hardware bit a few lines below
        // this same function - if this case returns without resetting the
        // index first, the guest's retried store re-triggers PML_FULL on
        // every single re-entry instead of reaching that tail even once.
        if (pState->pPmlBuffer && pState->pBackend->m_bPmlActive) {
            u64 u64PmlIdx = 0;
            __vmx_vmread(VMCS_GUEST_PML_INDEX, &u64PmlIdx);
            u32 u32Start;
            u32 u32Count;
            if (u64PmlIdx == 0xFFFFull) {
                // Intel SDM: on the exit that reports the buffer full, the
                // index has wrapped past 0 to 0xFFFF, not stayed at 0 - at
                // that point all 512 slots hold a valid logged GPA. The
                // general "index+1" formula below is only valid for the
                // normal 0..511 range and underflows here.
                u32Start = 0;
                u32Count = PML_ENTRY_COUNT;
            } else {
                u32Start = static_cast<u32>(u64PmlIdx) + 1;
                u32Count = PML_ENTRY_COUNT - u32Start;
            }
            if (u32Count > 0)
                pState->pBackend->m_oDirtyLog.Record(&pState->pPmlBuffer[u32Start], u32Count);
            RtlZeroMemory(pState->pPmlBuffer, PAGE_SIZE);
        }
        __vmx_vmwrite(VMCS_GUEST_PML_INDEX, PML_ENTRY_COUNT - 1);
        return true;
    }

    case VMX_REASON_MTF: {
        // IDT guard trampoline: re-arm descriptor-table exiting after the
        // one instruction the guest just executed natively.
        if (pState->pBackend->m_u32DescTrampoline) {
            InterlockedExchange(reinterpret_cast<volatile long*>(
                const_cast<volatile u32*>(
                    &pState->pBackend->m_u32DescTrampoline)), 0);
            u64 u64Sec = 0;
            __vmx_vmread(VMCS_CTRL_CPU_BASED2, &u64Sec);
            const bool bKeep =
                idt::Idt_Guard().Is_Enabled() ||
                (pState->pBackend->m_u32DescExitMask & (1u << 1)) != 0;
            if (bKeep)
                u64Sec |= (1ull << 2);
            else
                u64Sec &= ~(1ull << 2);
            __vmx_vmwrite(VMCS_CTRL_CPU_BASED2, u64Sec);
        }

        // IDT guard repair/re-snapshot. Read the guest IDTR from the VMCS:
        // SIDT in root mode would return the host table, not the guest's.
        if (pState->pVcpu && idt::Idt_Guard().Is_Enabled()) {
            u64 u64IdtBase = 0, u64IdtLimit = 0, u64Cr3 = 0;
            __vmx_vmread(VMCS_GUEST_IDTR_BASE, &u64IdtBase);
            __vmx_vmread(VMCS_GUEST_IDTR_LIMIT, &u64IdtLimit);
            __vmx_vmread(VMCS_GUEST_CR3, &u64Cr3);
            idt::Idt_Guard().On_Mtf_Complete(
                u64IdtBase, static_cast<u16>(u64IdtLimit), u64Cr3);
        }

        // Restore a shadow/W^X page before the after-scrub path can return:
        // both states are independent and the MTF bit is cleared once below.
        if (pState->pHookManager)
            (void)pState->pHookManager->Handle_Mtf_Restore(*pState->pVcpu);

        // Debuggee transparency: if the after-scrub return path armed a
        // scrub, the TF-forced SYSRET single step surfaces here. Scrub, then
        // clear the trap so the guest continues without it.
        if (pState->pVcpu) {
            const u64 u64Tid = reinterpret_cast<u64>(PsGetCurrentThreadId());
            if (emulate::After_Scrub().Should_Scrub(*pState->pVcpu, u64Tid)) {
                (void)emulate::After_Scrub().Scrub(*pState->pVcpu);
                u64 u64Rflags = 0;
                __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
                __vmx_vmwrite(VMCS_GUEST_RFLAGS, u64Rflags & ~(1ull << 8));
            }
        }

        // The MTF fired for one instruction; disarm it unconditionally.
        {
            u64 u64Proc = 0;
            __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
            __vmx_vmwrite(VMCS_CTRL_CPU_BASED, u64Proc & ~(1ull << 27));
        }
        return true;
    }

    case VMX_REASON_CR_ACCESS: {
        u64 u64Qual = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Qual);
        const u32 u32Cr      = static_cast<u32>(u64Qual) & 0xF;
        const u32 u32Type    = (static_cast<u32>(u64Qual) >> 4) & 0x3;
        const u32 u32Gpr     = (static_cast<u32>(u64Qual) >> 8) & 0xF;

        if (u32Type == 0) {
            u64 u64Val = Read_Cr_Dr_Gpr(u32Gpr, pState);
            u64 u64Real = u64Val;
            if (pState->pShapeshift)
                pState->pShapeshift->Handle_Cr_Write(u32Cr, u64Val, u64Real);
            if (u32Cr == 0) {
                // Enforce PE (0), PG (31), NE (5) - cannot be cleared in VMX.
                u64Real |= (1ull << 0) | (1ull << 5) | (1ull << 31);
                __vmx_vmwrite(VMCS_GUEST_CR0, u64Real);
                __vmx_vmwrite(VMCS_CTRL_CR0_READ_SHADOW, u64Val);
            } else if (u32Cr == 3) {
                __vmx_vmwrite(VMCS_GUEST_CR3, u64Real & ~(1ull << 63));
                if (pState->pBackend->m_bHasVpid)
                    Invvpid_Single_Context(
                        static_cast<u16>(pState->pVcpu->u32Index + 1));
            } else if (u32Cr == 4) {
                // Enforce VMXE (13) - must stay set while VMX is active.
                u64Real |= (1ull << 13);
                __vmx_vmwrite(VMCS_GUEST_CR4, u64Real);
                __vmx_vmwrite(VMCS_CTRL_CR4_READ_SHADOW, u64Val);
            }
        } else if (u32Type == 1) {
            u64 u64Val = 0;
            if (u32Cr == 0)      __vmx_vmread(VMCS_GUEST_CR0, &u64Val);
            else if (u32Cr == 3) __vmx_vmread(VMCS_GUEST_CR3, &u64Val);
            else if (u32Cr == 4) __vmx_vmread(VMCS_GUEST_CR4, &u64Val);
            if (pState->pShapeshift)
                pState->pShapeshift->Handle_Cr_Read(u32Cr, u64Val);
            Write_Cr_Dr_Gpr(u32Gpr, pState, u64Val);
        } else if (u32Type == 2) {
            u64 u64Cr0 = 0;
            __vmx_vmread(VMCS_GUEST_CR0, &u64Cr0);
            __vmx_vmwrite(VMCS_GUEST_CR0, u64Cr0 & ~(1ull << 3));
        } else {
            u64 u64Cr0 = 0;
            __vmx_vmread(VMCS_GUEST_CR0, &u64Cr0);
            const u16 u16Src = static_cast<u16>(u64Qual >> 16);
            u64Cr0 = (u64Cr0 & ~0xFull) | (u16Src & 0xF);
            __vmx_vmwrite(VMCS_GUEST_CR0, u64Cr0);
        }

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_DR_ACCESS: {
        u64 u64Qual = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Qual);
        u32 u32Dr   = static_cast<u32>(u64Qual) & 0x7;
        const u32 u32Dir  = (static_cast<u32>(u64Qual) >> 4) & 0x1;
        const u32 u32Gpr  = (static_cast<u32>(u64Qual) >> 8) & 0xF;

        // DR4/DR5 alias to DR6/DR7 when CR4.DE is clear.
        u64 u64Cr4 = 0;
        __vmx_vmread(VMCS_GUEST_CR4, &u64Cr4);
        if (u32Dr == 4 || u32Dr == 5) {
            if (u64Cr4 & (1ull << 3)) {   // CR4.DE set -> #UD
                event::Vmx_Inject_Ud();
                return true;
            }
            u32Dr = (u32Dr == 4) ? 6u : 7u;
        }

        // DR7.GD (bit 13): general-detect fault -> clear GD, set DR6.BD, inject #DB.
        u64 u64Dr7 = __readdr(7);
        if (u64Dr7 & (1ull << 13)) {
            u64Dr7 &= ~(1ull << 13);
            __writedr(7, u64Dr7);
            u64 u64Dr6 = __readdr(6);
            u64Dr6 |= (1ull << 13);  // DR6.BD
            __writedr(6, u64Dr6);
            event::Vmx_Inject(EXCEPTION_VECTOR_DEBUG, 0, 0, false);
            return true;
        }

        if (u32Dir == 0) {
            u64 u64Val = Read_Cr_Dr_Gpr(u32Gpr, pState);
            if ((u32Dr == 6 || u32Dr == 7) && (u64Val >> 32)) {
                event::Vmx_Inject_Gp(0);
                return true;
            }
            if (pState->pShapeshift &&
                pState->pShapeshift->Handle_Dr_Write(u32Dr, u64Val)) {
                // Shadow absorbed it.
            } else {
                __writedr(u32Dr, u64Val);
            }
        } else {
            u64 u64Val = __readdr(u32Dr);
            if (pState->pShapeshift)
                pState->pShapeshift->Handle_Dr_Read(u32Dr, u64Val);
            Write_Cr_Dr_Gpr(u32Gpr, pState, u64Val);
        }

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_IO_INSTRUCTION: {
        u64 u64Qual = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Qual);
        const u16 u16Port = static_cast<u16>(u64Qual >> 16);
        const u32 u32Size = (static_cast<u32>(u64Qual) & 0x7) + 1;
        const bool bIn    = !!(u64Qual & (1ull << 3));
        const bool bStr   = !!(u64Qual & (1ull << 4));
        const bool bRep   = !!(u64Qual & (1ull << 5));

        if (bStr) {
            // String I/O (INS/OUTS): RSI/RDI holds the buffer, RCX the
            // count (if REP prefixed).  Pattern from hvpp (paraphrased).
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
            // Update pointer: DF=1 decrements, DF=0 increments.
            u64 u64Rflags = 0;
            __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
            const u64 u64Delta = static_cast<u64>(u32Count) * u32Size;
            ru64Ptr += (u64Rflags & (1ull << 10)) ? -u64Delta : u64Delta;
            if (bRep)
                pState->aGuestGprs[1] = 0;  // RCX = 0
        } else {
            if (bIn) {
                u32 u32Val = 0;
                if (u32Size == 1)      u32Val = __inbyte(u16Port);
                else if (u32Size == 2) u32Val = __inword(u16Port);
                else                   u32Val = __indword(u16Port);
                pState->aGuestGprs[0] = (pState->aGuestGprs[0] &
                    ~((1ull << (u32Size * 8)) - 1)) | u32Val;
            } else {
                const u32 u32Val = static_cast<u32>(pState->aGuestGprs[0]);
                if (u32Size == 1)      __outbyte(u16Port, static_cast<u8>(u32Val));
                else if (u32Size == 2) __outword(u16Port, static_cast<u16>(u32Val));
                else                   __outdword(u16Port, u32Val);
            }
        }

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_HLT:
        return true;

    case VMX_REASON_RDTSC: {
        u64 u64Tsc = __rdtsc();
        if (pState->pShapeshift)
            u64Tsc = pState->pShapeshift->Adjust_Tsc(u64Tsc);
        if (pState->pVcpu)
            spoof::Timing_Jitter().Handle_Rdtsc(pState->pVcpu->oJitterState, u64Tsc);
        pState->aGuestGprs[0] = u64Tsc & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Tsc >> 32;

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_RDTSCP: {
        u32 u32Aux = 0;
        u64 u64Tsc = __rdtscp(&u32Aux);
        if (pState->pShapeshift)
            u64Tsc = pState->pShapeshift->Adjust_Tsc(u64Tsc);
        if (pState->pVcpu)
            spoof::Timing_Jitter().Handle_Rdtsc(pState->pVcpu->oJitterState, u64Tsc);
        pState->aGuestGprs[0] = u64Tsc & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Tsc >> 32;
        pState->aGuestGprs[1] = u32Aux;

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_RDPMC: {
        const u32 u32Ecx = static_cast<u32>(pState->aGuestGprs[1]);
        u64 u64Val = __readpmc(u32Ecx);
        pState->aGuestGprs[0] = u64Val & 0xFFFFFFFF;
        pState->aGuestGprs[2] = u64Val >> 32;

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_INVD:
    case VMX_REASON_WBINVD: {
        __wbinvd();
        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_INVLPG: {
        u64 u64Addr = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Addr);
        if (pState->pBackend->m_bHasVpid) {
            u64 u64Vpid = 0;
            __vmx_vmread(VMCS_CTRL_VPID, &u64Vpid);
            Invvpid_Individual_Addr(static_cast<u16>(u64Vpid), u64Addr);
        } else {
            __invlpg(reinterpret_cast<void*>(u64Addr));
        }
        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_XSETBV: {
        const u32 u32Ecx = static_cast<u32>(pState->aGuestGprs[1]);
        const u64 u64Val = (pState->aGuestGprs[0] & 0xFFFFFFFF) |
                           (pState->aGuestGprs[2] << 32);
        // CR4.OSXSAVE must be set for XSETBV to be valid.
        {
            u64 u64Cr4 = 0;
            __vmx_vmread(VMCS_GUEST_CR4, &u64Cr4);
            if (!(u64Cr4 & (1ull << 18))) {
                event::Vmx_Inject_Ud();
                return true;
            }
        }
        // CPL check: XSETBV is ring-0 only.
        {
            u64 u64Ss = 0;
            __vmx_vmread(VMCS_GUEST_SS_AR, &u64Ss);
            if (((u64Ss >> 5) & 3) != 0) {
                event::Vmx_Inject_Gp(0);
                return true;
            }
        }
        if (u32Ecx != 0) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        if (!(u64Val & 1)) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        if ((u64Val & 4) && !(u64Val & 2)) {
            event::Vmx_Inject_Gp(0);
            return true;
        }
        _xsetbv(u32Ecx, u64Val);
        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_PAUSE:
        _mm_pause();
        return true;

    case VMX_REASON_MONITOR:
    case VMX_REASON_MWAIT: {
        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_INVPCID: {
        // INVPCID -> INVVPID mapping (hvpp/barevisor pattern).
        // Exit qualification [1:0] = type, VMCS_RO_INSTR_INFO has register info.
        u64 u64Qual = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Qual);
        const u32 u32Type = static_cast<u32>(u64Qual) & 0x3;

        u64 u64Vpid = 0;
        if (pState->pBackend->m_bHasVpid)
            __vmx_vmread(VMCS_CTRL_VPID, &u64Vpid);
        const u16 u16Vpid = static_cast<u16>(u64Vpid);

        switch (u32Type) {
        case 0:  // Individual address
            Invvpid_Individual_Addr(u16Vpid, u64Qual);
            break;
        case 1:  // Single context
            Invvpid_Single_Context(u16Vpid);
            break;
        case 2:  // All contexts
            Invvpid_Single_Context(u16Vpid);
            break;
        case 3:  // All contexts retaining globals
            Invvpid_Single_Context_Retain_Globals(u16Vpid);
            break;
        }

        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_PREEMPT_TIMER:
        // Preemption timer expired - inject no event, just resume.
        // A future handler can set bTeardown or inject a #DB here.
        ANIMUS_DEBUG("VMX preemption timer fired");
        return true;

    case VMX_REASON_XSAVES:
    case VMX_REASON_XRSTORS: {
        // XSAVES/XRSTORS passthrough - these don't need interception for
        // a passthrough hypervisor, but if the secondary control bit is set
        // we must handle the exit. Re-execute natively by disabling the
        // intercept for this VCPU (the bit was set because the CPU might
        // not support XSAVES without the intercept control).
        u64 u64Rip = 0, u64Len = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64Rip);
        __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
        __vmx_vmwrite(VMCS_GUEST_RIP, u64Rip + u64Len);
        return true;
    }

    case VMX_REASON_VMFUNC: {
        // VMFUNC exit: the guest issued VMFUNC but the function failed
        // (e.g., invalid EPTP index). Inject #UD since the operation was not
        // completed. The exit qualification holds the VMFUNC number (EAX).
        ANIMUS_WARN("VMFUNC exit: function %llu failed",
                    pState->aGuestGprs[0] & 0xFFFFFFFF);
        event::Vmx_Inject_Ud();
        return true;
    }

    case VMX_REASON_INVALID_STATE: {
        // VM-entry failure due to invalid guest state. Dump diagnostic fields
        // so the developer can see what went wrong (HyperPlatform / hvpp pattern).
        u64 u64Err = 0, u64Qual = 0;
        __vmx_vmread(VMCS_RO_INSTR_ERROR, &u64Err);
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &u64Qual);
        u64 u64GuestCr0 = 0, u64GuestCr4 = 0, u64GuestEfer = 0;
        __vmx_vmread(VMCS_GUEST_CR0, &u64GuestCr0);
        __vmx_vmread(VMCS_GUEST_CR4, &u64GuestCr4);
        __vmx_vmread(VMCS_GUEST_IA32_EFER_FULL, &u64GuestEfer);
        ANIMUS_ERR("VM-entry failure: reason=%u err=%llu qual=0x%llx "
                   "CR0=0x%llx CR4=0x%llx EFER=0x%llx",
                   u32Reason, u64Err, u64Qual,
                   u64GuestCr0, u64GuestCr4, u64GuestEfer);
        __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
        __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
        __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        pState->u64ExitVm = 1;
        return false;
    }

    default:
        ANIMUS_ERR("unhandled VMX exit reason %u - tearing down", u32Reason);
        __vmx_vmread(VMCS_GUEST_RIP, &pState->u64GuestRip);
        __vmx_vmread(VMCS_GUEST_RSP, &pState->u64GuestRsp);
        __vmx_vmread(VMCS_GUEST_RFLAGS, &pState->u64GuestRflags);
        __vmx_off();
        cpu::Write_Cr4(cpu::Read_Cr4() & ~CR4_VMXE);
        pState->u64ExitVm = 1;
        return false;
    }
    }();

    // Optional exit trace ring: record this exit if armed. Cheap when
    // disabled (one read of the config's enabled flag).
    if (pState->pVcpu && trace::Exit_Trace().Is_Enabled()) {
        u64 u64TraceRip = 0, u64TraceCr3 = 0;
        __vmx_vmread(VMCS_GUEST_RIP, &u64TraceRip);
        __vmx_vmread(VMCS_GUEST_CR3, &u64TraceCr3);
        trace::Exit_Trace().Record_Vmx(u32Reason, u64TraceRip, u64TraceCr3);
    }

    // Record exit statistics for this VCPU.
    {
        auto& rStats = pState->pVcpu->oExitStats;
        switch (u32Reason) {
        case VMX_REASON_CPUID:          rStats.Record(ExitReason::CPUID); break;
        case VMX_REASON_RDMSR:          rStats.Record(ExitReason::RDMSR); break;
        case VMX_REASON_WRMSR:          rStats.Record(ExitReason::WRMSR); break;
        case VMX_REASON_VMCALL:         rStats.Record(ExitReason::VMCALL); break;
        case VMX_REASON_CR_ACCESS:      rStats.Record(ExitReason::CR_ACCESS); break;
        case VMX_REASON_DR_ACCESS:      rStats.Record(ExitReason::DR_ACCESS); break;
        case VMX_REASON_IO_INSTRUCTION: rStats.Record(ExitReason::IO_INSTRUCTION); break;
        case VMX_REASON_EXCEPTION_NMI:  rStats.Record(ExitReason::EXCEPTION); break;
        case VMX_REASON_EXTERNAL_INT:   rStats.Record(ExitReason::EXTERNAL_INTERRUPT); break;
        case VMX_REASON_EPT_VIOLATION:  rStats.Record(ExitReason::EPT_NPT_FAULT); break;
        case VMX_REASON_RDTSC:
        case VMX_REASON_RDTSCP:         rStats.Record(ExitReason::RDTSC); break;
        case VMX_REASON_XSETBV:         rStats.Record(ExitReason::XSETBV); break;
        case VMX_REASON_MTF:            rStats.Record(ExitReason::MTF); break;
        case VMX_REASON_MONITOR:        rStats.Record(ExitReason::MONITOR); break;
        case VMX_REASON_MWAIT:          rStats.Record(ExitReason::MWAIT); break;
        case VMX_REASON_GDTR_IDTR_ACCESS:
        case VMX_REASON_LDTR_TR_ACCESS: rStats.Record(ExitReason::DESCRIPTOR_TABLE); break;
        case VMX_REASON_VMFUNC:         rStats.Record(ExitReason::VMFUNC); break;
        default:                        rStats.Record(ExitReason::UNKNOWN); break;
        }
    }

    // Debuggee transparency: re-inject the single-step trap an emulated
    // instruction would have raised on real hardware. See
    // Is_Emulated_Instruction_Exit for why this is needed at all.
    if (bResume && Is_Emulated_Instruction_Exit(u32Reason)) {
        u64 u64Rflags = 0;
        __vmx_vmread(VMCS_GUEST_RFLAGS, &u64Rflags);
        if (u64Rflags & (1ull << 8))   // TF
            event::Vmx_Inject_Db();
    }

    // Lazy exception bitmap update: if user-mode changed the bitmap via IOCTL,
    // apply it on the next exit (we're in VMX root mode here, VMWRITE is safe).
    // Multi-LP note: m_oExBmpDirty (like every toggle below) carries one bit
    // PER LP, not one shared bit - a single shared flag would only ever be
    // consumed by whichever LP happened to exit first, leaving every other
    // LP silently running the stale setting forever. See LpDirtyFlags.
    if (pState->pBackend->m_oExBmpDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        __vmx_vmwrite(VMCS_CTRL_EXCEPTION_BITMAP, pState->pBackend->m_u32ExceptionBitmap);
    }

    // Lazy CR0/CR4 guest-host mask update: IOCTL_CR_WRITE_INTERCEPT toggles
    // whether ALL guest writes to CR0/CR4 cause a VM exit (debugger use case
    // is "stop on any CR change", not per-bit filtering). Composes on top of
    // Shapeshift's Get_Cr_Shadow() base mask captured at Setup_Vcpu: the base
    // mask's bits always exit; the debugger flag ORs in the rest when set.
    if (pState->pBackend->m_oCrDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        const u64 u64Cr0Mask = pState->pBackend->m_u64Cr0BaseMask |
                               (pState->pBackend->m_bCr0WriteExit ? ~0ull : 0ull);
        const u64 u64Cr4Mask = pState->pBackend->m_u64Cr4BaseMask |
                               (pState->pBackend->m_bCr4WriteExit ? ~0ull : 0ull);
        __vmx_vmwrite(VMCS_CTRL_CR0_GUEST_HOST_MASK, u64Cr0Mask);
        __vmx_vmwrite(VMCS_CTRL_CR4_GUEST_HOST_MASK, u64Cr4Mask);
    }

    // Lazy descriptor-table exiting toggle. VMX has a single secondary-control
    // bit covering SGDT/SIDT/LGDT/LIDT/SLDT/LLDT/STR/LTR - there's no per-
    // register control - so we track a bitmask of which registers the
    // debugger asked for and only clear the hardware bit once all are off.
    // The trampoline check must short-circuit BEFORE Test_And_Clear: while a
    // one-shot MTF trampoline is in flight we must not consume this LP's
    // dirty bit yet, or the pending change would be lost once the
    // trampoline completes with nothing left to tell it to re-apply.
    if (pState->pBackend->m_bHasSecondary && !pState->pBackend->m_u32DescTrampoline &&
        pState->pBackend->m_oDescDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        u64 u64Sec = 0;
        __vmx_vmread(VMCS_CTRL_CPU_BASED2, &u64Sec);
        if (pState->pBackend->m_u32DescExitMask)
            u64Sec |= (1ull << 2);   // SECONDARY_EXEC_DESC_TABLE_EXITING
        else
            u64Sec &= ~(1ull << 2);
        __vmx_vmwrite(VMCS_CTRL_CPU_BASED2, u64Sec);
    }

    // Lazy PML toggle: Enable_Pml()/Disable_Pml() only flip m_bPmlActive and
    // the software DirtyLog ring synchronously (can't VMWRITE from an
    // arbitrary IOCTL thread outside VMX root). The actual hardware bit -
    // and the VMCS PML address/index fields, which must be (re)written
    // before the bit goes live - are applied here, in VMX root, on each
    // LP's own next exit.
    if (pState->pBackend->m_oPmlDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        u64 u64Sec2 = 0;
        __vmx_vmread(VMCS_CTRL_CPU_BASED2, &u64Sec2);
        if (pState->pBackend->m_bPmlActive && pState->pPmlBuffer) {
            __vmx_vmwrite(VMCS_CTRL_PML_ADDRESS_FULL, pState->paPmlBuffer);
            __vmx_vmwrite(VMCS_GUEST_PML_INDEX, PML_ENTRY_COUNT - 1);
            u64Sec2 |= CPU_BASED2_ENABLE_PML;
        } else {
            u64Sec2 &= ~static_cast<u64>(CPU_BASED2_ENABLE_PML);
        }
        __vmx_vmwrite(VMCS_CTRL_CPU_BASED2, u64Sec2);
    }

    // Lazy I/O port bitmap update. m_aIoChanges is a persistent, deduplicated
    // table of every port override configured so far (Set/Clear upsert their
    // port's entry in place rather than appending a new one each call) -
    // never drained to empty - so every LP can independently replay the
    // WHOLE table into its own private I/O bitmap copy on its own next exit;
    // replaying is idempotent (each entry just sets or clears one bit).
    if (pState->pBackend->m_oIoDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        VmxBackend::IoChange aLocalChanges[VmxBackend::IO_CHANGE_QUEUE_SIZE];
        u32 u32Count = 0;
        KeAcquireSpinLockAtDpcLevel(&pState->pBackend->m_oIoQueueLock);
        u32Count = pState->pBackend->m_u32IoChangeCount;
        for (u32 i = 0; i < u32Count; ++i)
            aLocalChanges[i] = pState->pBackend->m_aIoChanges[i];
        KeReleaseSpinLockFromDpcLevel(&pState->pBackend->m_oIoQueueLock);

        for (u32 i = 0; i < u32Count; ++i) {
            const auto& c = aLocalChanges[i];
            u8* pBitmap = (c.u16Port < 0x8000)
                ? static_cast<u8*>(pState->pIoBitmapA)
                : static_cast<u8*>(pState->pIoBitmapB);
            const u16 u16Bit = c.u16Port & 0x7FFF;
            if (c.bSet)
                pBitmap[u16Bit / 8] |= static_cast<u8>(1u << (u16Bit % 8));
            else
                pBitmap[u16Bit / 8] &= static_cast<u8>(~(1u << (u16Bit % 8)));
        }
    }

    // Lazy EFER.SCE syscall-hook toggle. Clearing SCE makes every guest
    // SYSCALL instruction raise #UD (caught below, in the exception
    // handler, which emulates it) instead of transferring to LSTAR.
    // Preserves every other EFER bit (LMA/LME/NXE) - only SCE moves.
    if (pState->pBackend->m_oSyscallHookDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        u64 u64Efer = 0;
        __vmx_vmread(VMCS_GUEST_IA32_EFER_FULL, &u64Efer);
        if (pState->pBackend->Is_Syscall_Hook_Active())
            u64Efer &= ~x86::EFER_SCE;
        else
            u64Efer |= x86::EFER_SCE;
        __vmx_vmwrite(VMCS_GUEST_IA32_EFER_FULL, u64Efer);
    }

    // Lazy intercept toggling: apply the current absolute on/off state for
    // the 9 controllable bits to proc-based controls. m_u32InterceptOnMask
    // is a sticky absolute mask (updated via Or/And-not in Set_Intercept),
    // not a transient delta queue, so replaying it on any LP is idempotent.
    if (pState->pBackend->m_oIntDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        const u32 u32OnMask = pState->pBackend->m_u32InterceptOnMask;
        {
            // Map intercept codes to VMX primary proc-based control bits.
            static constexpr u32 kMap[] = {
                1u << 12,  // 0 RDTSC
                1u << 11,  // 1 RDPMC
                0,         // 2 CPUID - always exits, no control bit
                1u << 7,   // 3 HLT
                1u << 9,   // 4 INVLPG
                1u << 24,  // 5 IO - unconditional I/O exiting
                1u << 28,  // 6 MSR - use MSR bitmap, cannot toggle per-MSR here
                1u << 30,  // 7 PAUSE - PAUSE exiting
                1u << 23,  // 8 DR - MOV-DR exiting
            };
            u64 u64Proc = 0;
            __vmx_vmread(VMCS_CTRL_CPU_BASED, &u64Proc);
            for (u32 i = 0; i <= 8; ++i) {
                if (!kMap[i]) continue;
                if (u32OnMask & (1u << i))
                    u64Proc |= kMap[i];
                else
                    u64Proc &= ~static_cast<u64>(kMap[i]);
            }
            __vmx_vmwrite(VMCS_CTRL_CPU_BASED, u64Proc);
        }
    }

    // Lazy MSR bitmap update. m_aMsrChanges is a persistent, deduplicated
    // table (Set/Clear_Msr_Intercept upsert their MSR's entry in place) -
    // never drained to empty - so every LP replays the WHOLE table into its
    // own private MSR bitmap copy on its own next exit. A single shared
    // "claim and clear" flag would only ever reach the first LP to exit;
    // see LpDirtyFlags. Still copied out under the spinlock (briefly, held
    // only long enough to memcpy) rather than read live
    if (pState->pBackend->m_oMsrDirty.Test_And_Clear(pState->pVcpu->u32Index)) {
        VmxBackend::MsrChange aLocalChanges[VmxBackend::MSR_CHANGE_QUEUE_SIZE];
        u32 u32Count = 0;
        KeAcquireSpinLockAtDpcLevel(&pState->pBackend->m_oMsrQueueLock);
        u32Count = pState->pBackend->m_u32MsrChangeCount;
        for (u32 i = 0; i < u32Count; ++i)
            aLocalChanges[i] = pState->pBackend->m_aMsrChanges[i];
        KeReleaseSpinLockFromDpcLevel(&pState->pBackend->m_oMsrQueueLock);

        for (u32 i = 0; i < u32Count; ++i) {
            const auto& c = aLocalChanges[i];
            if (c.bSet)
                filter::MsrFilter::Set_Vmx_Intercept(pState->pMsrBitmap, c.u32Msr, c.bRead, c.bWrite);
            else
                filter::MsrFilter::Clear_Vmx_Intercept(pState->pMsrBitmap, c.u32Msr, c.bRead, c.bWrite);
        }
    }

    // Lazy DR update: apply hardware breakpoint changes to guest DR0-3/DR7.
    // this previously (a) read a shared backend-level
    // array instead of this VCPU's own state - fixed by moving the table
    // to Vcpu (see Vcpu::aHwBp) - and (b) only ever wrote DR7, never the
    // DR0-3 address registers VMX does not virtualize via the VMCS, so
    // the breakpoint's actual address was never programmed into hardware.
    // __writedr targets the physical DR register directly, which is safe
    // here because the guest, not the host, owns DR0-3/DR7 while running
    // (VMX does not auto-save/restore them across VM-entry/exit).
    if (pState->pVcpu->u32DrDirty) {
        KeAcquireSpinLockAtDpcLevel(&pState->pVcpu->oHwBpLock);
        Vcpu::HwBreakpoint aLocalBp[4];
        for (u32 s = 0; s < 4; ++s)
            aLocalBp[s] = pState->pVcpu->aHwBp[s];
        pState->pVcpu->u32DrDirty = 0;
        KeReleaseSpinLockFromDpcLevel(&pState->pVcpu->oHwBpLock);

        u64 u64Dr7 = 0;
        __vmx_vmread(VMCS_GUEST_DR7, &u64Dr7);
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
        __vmx_vmwrite(VMCS_GUEST_DR7, u64Dr7);
    }

    // Immediate VM-exit request: set preemption timer to 0 so the very next
    // VMRESUME fires a preemption-timer exit. The handler can then apply
    // whatever state change was requested (intercept updates, etc.).
    if (pState->pBackend->m_u32ImmediateExit &&
        pState->pBackend->m_bHasPreemptTimer) {
        InterlockedExchange(reinterpret_cast<volatile long*>(
            &pState->pBackend->m_u32ImmediateExit), 0);
        __vmx_vmwrite(VMCS_GUEST_PREEMPT_TIMER_VALUE, 0);
    }

    // IDT-vectoring info: if a VM exit occurred during delivery of an event
    // through the IDT (e.g. a page fault during a #GP handler), the original
    // event must be re-injected so the guest doesn't lose it. This is the
    // pattern from HyperPlatform/barevisor for correct event delivery.
    if (bResume) {
        u64 u64IdtInfo = 0;
        __vmx_vmread(VMCS_RO_IDT_VECTORING_INFO, &u64IdtInfo);
        if (u64IdtInfo & (1ull << 31)) {
            __vmx_vmwrite(VMCS_CTRL_VMENTRY_INTR_INFO,
                          u64IdtInfo & 0xFFFFFFFF);
            if (u64IdtInfo & (1ull << 11)) {
                u64 u64IdtErr = 0;
                __vmx_vmread(VMCS_RO_IDT_VECTORING_ERRCODE, &u64IdtErr);
                __vmx_vmwrite(VMCS_CTRL_VMENTRY_EXCEPTION_ERRCODE,
                              u64IdtErr);
            }
            // Also need the instruction length for software interrupts/exceptions.
            const u32 u32Type = (static_cast<u32>(u64IdtInfo) >> 8) & 0x7;
            if (u32Type == 4 || u32Type == 6) {
                u64 u64Len = 0;
                __vmx_vmread(VMCS_RO_INSTR_LENGTH, &u64Len);
                __vmx_vmwrite(VMCS_CTRL_VMENTRY_INSTR_LENGTH, u64Len);
            }
        }
    }

    // Deferred SLAT flush. Two sources:
    //  - ISlat::Request_Invalidate(): a permission change made from the
    //    guest-context IOCTL path, where INVEPT/INVVPID is illegal. Every LP
    //    compares the shared generation against the last one it flushed and
    //    flushes its own translations here, in root mode.
    //  - the IDT guard's older single-consumer request.
    if (pState->pVcpu && pState->pVcpu->pSlat) {
        const u32 u32SlatGen = pState->pVcpu->pSlat->Invalidate_Generation();
        if (u32SlatGen != pState->pVcpu->u32SlatGenSeen) {
            pState->pVcpu->u32SlatGenSeen = u32SlatGen;
            pState->pVcpu->pSlat->Invalidate();
        } else if (idt::Idt_Guard().Take_Flush_Pending()) {
            pState->pVcpu->pSlat->Invalidate();
        }
    }

    return bResume;
}

// Thin IRQL wrapper around the whole exit handler. Every path through the
// body - success, fatal teardown, and all the early returns in between - must
// leave the host LP at the IRQL it arrived with. Raising here rather than in
// the body makes that impossible to forget per-return; the previous code
// raised once at the top and lowered once at the bottom, so any early return
// (there were 58) resumed the guest with the host KPCR still at
// DISPATCH_LEVEL, and every subsequent exit then saw DISPATCH_LEVEL as the
// "old" value and never lowered it either.
extern "C" bool Handle_Vmx_Exit(VmxState* pState) {
    const KIRQL eOldIrql = KeGetCurrentIrql();
    if (eOldIrql < DISPATCH_LEVEL)
        KeRaiseIrqlToDpcLevel();

    const bool bResume = Handle_Vmx_Exit_Body(pState);

    if (eOldIrql < DISPATCH_LEVEL)
        KeLowerIrql(eOldIrql);
    return bResume;
}

IVirtualization* Create_Vmx_Backend() {
    static VmxBackend s_oBackend;
    return &s_oBackend;
}

} // namespace animus::intel
