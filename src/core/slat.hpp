// SPDX-License-Identifier: MIT
//
// second-level address translation interface (EPT on Intel, NPT on
// AMD). Backends implement it; core stays neutral.
#pragma once

#include "../shared/types.hpp"
#include "../shared/status.hpp"

namespace animus {

// Portable permission bits for Set_Permissions / Map_Page_Perm.
// EPT maps these to bits [2:0]; NPT maps R->Present, W->RW, X->!NX.
constexpr u8 SLAT_PERM_READ    = 1u << 0;
constexpr u8 SLAT_PERM_WRITE   = 1u << 1;
constexpr u8 SLAT_PERM_EXECUTE = 1u << 2;
constexpr u8 SLAT_PERM_RW      = SLAT_PERM_READ | SLAT_PERM_WRITE;
constexpr u8 SLAT_PERM_RX      = SLAT_PERM_READ | SLAT_PERM_EXECUTE;
constexpr u8 SLAT_PERM_RWX     = SLAT_PERM_READ | SLAT_PERM_WRITE | SLAT_PERM_EXECUTE;

class ISlat {
public:
    virtual ~ISlat() = default;

    virtual Status Build_Identity_Map() = 0;      // MTRR-correct identity map of host RAM
    // Free every paging-structure page. Build_Identity_Map() calls this first,
    // so a re-probe after sleep/resume rebuilds instead of stacking a second
    // map on the first (which leaked and eventually exhausted MAX_TABLES).
    // Only call once no LP can be running on this map.
    virtual void Release() = 0;
    virtual Status Map_Page(Paddr gpa, Paddr hpa) = 0;
    virtual Paddr Root_Pointer() const = 0;       // EPTP (Intel) / N_CR3 (AMD)

    // Flush this processor's cached SLAT translations. Only legal in VMX/SVM
    // root mode; on AMD this records a deferred request because the actual
    // flush control (VMCB.TLB_CONTROL) is consumed by the next VMRUN.
    virtual void Invalidate() = 0;

    // Safe from any context, including an IOCTL thread running in the guest
    // (non-root), where INVEPT/INVVPID would cause a VM exit and a #UD.
    // Bumps a generation that every LP compares against its own last-flushed
    // value in its exit handler, so each LP flushes its own translations.
    // This is what makes invalidation cross-LP: a single INVEPT only flushes
    // the executing logical processor.
    void Request_Invalidate() {
        InterlockedIncrement(&m_lInvalidateGen);
    }

    u32 Invalidate_Generation() const {
        return static_cast<u32>(InterlockedCompareExchange(
            const_cast<volatile LONG*>(&m_lInvalidateGen), 0, 0));
    }

    // Map a 4KB guest page to a host page with explicit permissions.
    // Splits a 2MB large page to 4KB entries if needed (like Map_Page).
    virtual Status Map_Page_Perm(Paddr paGpa, Paddr paHpa, u8 u8Perms) = 0;

    // Change permissions on an already-mapped 4KB page (must be split first).
    // Returns FAILED if the page is still part of a 2MB large page.
    virtual Status Set_Permissions(Paddr paGpa, u8 u8Perms) = 0;

    // Read current permissions of a 4KB page. Returns 0 if large or unmapped.
    virtual u8 Get_Permissions(Paddr paGpa) const = 0;

    // True when this SLAT format can express R=0,X=1. EPT's bits are
    // independent, so Intel can. NPT's long-mode page tables have no
    // separate read bit - Present always implies readable, so AMD is
    // false unconditionally (not gated on a guessed CPUID bit - no
    // verified capability changes this). See HookEntry::bAmdNxFallback.
    virtual bool Has_Execute_Only() const = 0;

    // True when this SLAT format can independently gate execute access by
    // guest privilege level - a supervisor-mode (CPL0) fetch and a user-mode
    // (CPL3) fetch through the same physical page can be allowed/denied
    // separately, in hardware, with no fault on the allowed side. Intel's
    // EPT "mode-based execute control" (MBE) VM-execution control adds a
    // second execute bit (XU) for user-mode linear addresses; nothing else
    // here provides that, so the default is false.
    virtual bool Has_Mode_Based_Execute() const { return false; }

    // Map paGpa to paHpa, splitting execute permission by CPL when
    // Has_Mode_Based_Execute() is true: bKernelExec gates CPL0 fetches,
    // bUserExec gates CPL3 fetches, independently. u8BasePerms carries the
    // non-execute bits (R/W); any SLAT_PERM_EXECUTE bit in it is ignored -
    // the two bool parameters are authoritative for execute.
    //
    // Default (no hardware mode-based split): both exec params collapse to
    // one hardware exec bit - a page executes at every CPL or none, exactly
    // like Map_Page_Perm before this existed. A caller that wants genuine
    // per-CPL gating without hardware support (AMD) must fault on every
    // execute and decide in software - see hook::HookManager's AMD path for
    // HookKind::MBEC_KERNEL_EXEC/MBEC_USER_EXEC.
    virtual Status Map_Page_Perm_Split_Exec(Paddr paGpa, Paddr paHpa, u8 u8BasePerms,
                                             bool bKernelExec, bool bUserExec) {
        u8 u8Perms = u8BasePerms & ~SLAT_PERM_EXECUTE;
        if (bKernelExec || bUserExec) u8Perms |= SLAT_PERM_EXECUTE;
        return Map_Page_Perm(paGpa, paHpa, u8Perms);
    }

private:
    volatile LONG m_lInvalidateGen = 0;
};

} // namespace animus
