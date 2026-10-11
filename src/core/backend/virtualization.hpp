// SPDX-License-Identifier: MIT
//
// the vendor backend interface. Intel (VMX) and AMD (SVM) implement
// IVirtualization; core drives everything through it. Kernel mode: no RTTI/
// exceptions, but abstract classes + virtual dispatch are fine.
#pragma once

#include <ntddk.h>
#include "../../shared/status.hpp"
#include "../exit/exit_reason.hpp"

namespace animus {

struct Vcpu;
namespace hook { class HookManager; }
namespace spoof { struct ShapeshiftConfig; }

// A lazy-apply dirty toggle that must reach every LP, not just whichever
// one happens to claim it first. A single shared flag is a race: the first
// LP to see it on its own next exit clears it and applies the change only
// to its own per-VMCS/VMCB state (exception bitmap, CR0/CR4 masks, EFER,
// per-VCPU MSR/IO bitmap copies, ...) - every other LP silently keeps the
// stale setting forever, since the flag that would have told it to apply
// is already gone. Mark_All_Dirty() sets one bit per LP (the caller passes
// smp::Get_Lp_Count()); each LP's own exit handler calls Test_And_Clear()
// with its own Vcpu::u32Index and only ever touches its own slot.
class LpDirtyFlags {
public:
    static constexpr u32 MAX_LPS = 256;

    void Mark_All_Dirty(u32 u32LpCount) {
        for (u32 i = 0; i < u32LpCount && i < MAX_LPS; ++i)
            InterlockedExchange(reinterpret_cast<volatile long*>(&m_au32Flags[i]), 1);
    }

    bool Test_And_Clear(u32 u32LpIndex) {
        if (u32LpIndex >= MAX_LPS) return false;
        return InterlockedExchange(reinterpret_cast<volatile long*>(&m_au32Flags[u32LpIndex]), 0) != 0;
    }

private:
    volatile u32 m_au32Flags[MAX_LPS] = {};
};

class IVirtualization {
public:
    virtual ~IVirtualization() = default;

    virtual Status Probe() = 0;
    virtual Status Enable_On_Cpu() = 0;
    virtual void   Disable_On_Cpu(Vcpu& oVcpu) = 0;
    virtual Status Setup_Vcpu(Vcpu& oVcpu) = 0;
    virtual Status Run(Vcpu& oVcpu) = 0;
    virtual ExitReason Classify_Exit(const Vcpu& oVcpu) = 0;
    virtual const char* Name() const = 0;
    virtual hook::HookManager* Hook_Manager() { return nullptr; }
    virtual void Set_Exception_Bitmap(u32 u32Bitmap) { (void)u32Bitmap; }
    // Read-back for callers (device.cpp's conditional-breakpoint wiring)
    // that need to OR/AND a single bit into the current bitmap from
    // outside either concrete backend class.
    virtual u32  Get_Exception_Bitmap() const { return 0; }
    virtual void Set_Intercept(u32 u32Code, bool bEnable) { (void)u32Code; (void)bEnable; }
    virtual void Request_Immediate_Exit() {}
    virtual bool Has_Preemption_Timer() const { return false; }
    virtual bool Has_Ept_Npt() const { return false; }
    virtual bool Has_Vpid_Asid() const { return false; }
    virtual bool Has_Mbec() const { return false; }
    virtual bool Has_Vmfunc() const { return false; }
    virtual bool Has_Pml() const { return false; }
    virtual Status Enable_Pml() { return Status::NOT_SUPPORTED; }
    virtual Status Disable_Pml() { return Status::NOT_SUPPORTED; }
    virtual u32  Drain_Dirty_Log(u64* pOut, u32 u32Max) { (void)pOut; (void)u32Max; return 0; }
    virtual u32  Dirty_Log_Overflows() const { return 0; }
    // One-time global (not per-LP) resource release, called once from
    // Animus::Stop() after every LP has been disabled. The backend itself
    // is a function-local static with driver-module lifetime (see
    // Create_Vmx_Backend/Create_Svm_Backend) - Stop() only clears the
    // pointer to it, so anything it allocated outside of per-LP state (e.g.
    // VmxBackend's PML dirty-log ring) needs an explicit release here or it
    // leaks across every load/unload cycle.
    virtual void Destroy_Global_Resources() {}
    // Status::OUT_OF_MEMORY means the lazy-apply queue is full; the caller's
    // change was dropped and must retry (e.g. after the next VM-exit drains it).
    virtual Status Set_Msr_Intercept(u32 u32Msr, bool bRead, bool bWrite) {
        (void)u32Msr; (void)bRead; (void)bWrite; return Status::NOT_SUPPORTED;
    }
    virtual Status Clear_Msr_Intercept(u32 u32Msr, bool bRead, bool bWrite) {
        (void)u32Msr; (void)bRead; (void)bWrite; return Status::NOT_SUPPORTED;
    }

    // u64TargetPid == 0 applies to every process (the original behavior);
    // a non-zero PID scopes the override to just that process, resolved
    // via process::Process_Track - the caller must have already called
    // Process_Track().Track(pid) (e.g. via an IOCTL) before registering
    // a scoped override, or it will simply never match any CR3.
    struct CpuidOverride { u32 u32Leaf; u32 u32Subleaf; u32 u32Eax; u32 u32Ebx; u32 u32Ecx; u32 u32Edx; u32 u32Mask; u64 u64TargetPid; };
    virtual Status Add_Cpuid_Override(const CpuidOverride& rOv) { (void)rOv; return Status::NOT_SUPPORTED; }

    // Hardware breakpoints (DR0-3) are per-VCPU hardware state, stored on
    // Vcpu::aHwBp directly (see vcpu.hpp) rather than
    // routed through the backend, since the backend has no access to the
    // Vcpu array it would need to target a specific VCPU. device.cpp
    // writes Vcpu::aHwBp/u32DrDirty directly under Vcpu::oHwBpLock; the
    // lazy-apply code in each vendor's exit handler reads from
    // pState->pVcpu, which is always the VCPU currently running.

    virtual void Enable_Cr_Write_Exit(u32 u32CrNum) { (void)u32CrNum; }
    virtual void Disable_Cr_Write_Exit(u32 u32CrNum) { (void)u32CrNum; }

    virtual void Set_Io_Port_Intercept(u16 u16Port) { (void)u16Port; }
    virtual void Clear_Io_Port_Intercept(u16 u16Port) { (void)u16Port; }

    virtual void Enable_Desc_Table_Exit(u32 u32Reg) { (void)u32Reg; }
    virtual void Disable_Desc_Table_Exit(u32 u32Reg) { (void)u32Reg; }
    // True when the backend can trap descriptor-table accesses (VMX
    // secondary-control "descriptor table exiting"). SVM leaves this false:
    // its IDTR intercept is not wired to a pass-through trampoline here.
    virtual bool Has_Desc_Table_Exit() const { return false; }

    // EFER.SCE syscall hook: clears EFER.SCE so every guest SYSCALL
    // instruction raises #UD instead of transferring to the kernel's
    // LSTAR handler. The exit handler detects that #UD is really a
    // trapped SYSCALL (not a genuine invalid opcode), emulates it via
    // emulate::Emulate_Syscall, and logs it to emulate::Syscall_Log().
    virtual Status Enable_Syscall_Hook()  { return Status::NOT_SUPPORTED; }
    virtual Status Disable_Syscall_Hook() { return Status::NOT_SUPPORTED; }

    // Feed the caller's spoofing config into the backend's Shapeshift
    // instance. Default no-op so test/partial backends stay valid; both
    // real vendors forward it to m_oShape.Apply_Config(). Hardware-side
    // TSC/CR fields are consumed in Setup_Vcpu, so callers must apply this
    // before START (the driver IOCTL enforces that).
    virtual void Apply_Shapeshift_Config(const spoof::ShapeshiftConfig&) {}

    // Best-effort devirtualize of the CURRENT processor, for a bugcheck
    // callback: no allocation, no KSPIN_LOCK, nothing that can fault or
    // block. Current LP only - every other LP is already NMI-frozen by
    // the time any bugcheck callback runs, so there's no safe way to
    // reach them; never iterate "every VCPU" here.
    virtual void Emergency_Devirtualize() { }
};

} // namespace animus
