// SPDX-License-Identifier: MIT
//
// EPT/NPT hook manager.
//
// Page-level permission control for W^X enforcement and memory monitoring.
// Inspired by HyperDbg's EPT hooking and NoirVisor's memory protection.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../slat.hpp"
#include "../vcpu.hpp"

namespace animus::hook {

enum PagePerm : u8 {
    PERM_NONE    = 0,
    PERM_READ    = SLAT_PERM_READ,
    PERM_WRITE   = SLAT_PERM_WRITE,
    PERM_EXECUTE = SLAT_PERM_EXECUTE,
    PERM_RW      = SLAT_PERM_RW,
    PERM_RX      = SLAT_PERM_RX,
    PERM_RWX     = SLAT_PERM_RWX,
};

struct ViolationInfo {
    Paddr paFault;
    u64   u64Rip;
    bool  bRead;
    bool  bWrite;
    bool  bExecute;
};

enum ViolationAction : u8 {
    ACTION_DENY     = 0,
    ACTION_ALLOW    = 1,
    ACTION_LOG_ONLY = 2,
};

using HookHandlerFn = ViolationAction(*)(const ViolationInfo& rInfo, void* pCtx);

struct HookEntry {
    Paddr    paPage;
    PagePerm eOriginalPerms;
    PagePerm eCurrentPerms;
    Paddr    paOriginalPage;    // shadow: original content (read-through)
    Paddr    paHookedPage;      // shadow: hooked content (execute)
    void*    pOriginalVa;       // virtual address of original shadow
    void*    pHookedVa;         // virtual address of hooked shadow
    bool     bActive;
    bool     bShadowed;         // true = classic EPT hook with shadow pages
    // true = inverted AMD scheme (no execute-only SLAT). Steady state is
    // paOriginalPage/RW; an execute fault swaps in paHookedPage/RX for one
    // single-stepped instruction, then swaps back. See hook.cpp.
    bool     bAmdNxFallback;
    bool     bNeedsMtf;         // true = waiting for MTF to restore execute-only
    // v8 audit, "failed MTF restoration still leaves a protection hole":
    // set once Handle_Mtf_Restore's SLAT restore fails and this entry's
    // actual permissions can no longer be trusted to match eCurrentPerms.
    // Sticky until the hook is removed - Handle_Violation denies every
    // further access to a page in this state rather than evaluating the
    // normal allow/deny policy against permissions that may not reflect
    // hardware reality.
    bool     bRestoreFailed;
    // Bumped whenever this slot is (re)allocated. A VCPU's pending MTF
    // restore records the generation it armed against, so a tombstoned slot
    // reused by a new hook cannot have the old restore applied to it.
    u32      u32Generation;
    // Optional per-page handler. The IDT guard registers one so a write
    // fault on the protected IDT page is handled independently of the
    // process-wide W^X handler. Falls back to the global handler when null.
    HookHandlerFn pfnPageHandler;
    void*         pPageHandlerCtx;
};

static constexpr u32 MAX_HOOKS = 256;

class HookManager {
public:
    Status Init(ISlat* pSlat);

    // Free every live hook's shadow pages and forget all entries. Teardown
    // only: callers must have disabled every LP first (nothing may still be
    // executing through these mappings), and the SLAT itself is released
    // right after, so no per-page permission restore is attempted.
    void Destroy();

    Status Set_Page_Permissions(Paddr paPage, PagePerm ePerms);

    // Attach/detach a handler to one page entry created by
    // Set_Page_Permissions or Add_Shadow_Hook. The per-page handler takes
    // precedence over the process-wide handler set via Set_Handler().
    Status Set_Page_Handler(Paddr paPage, HookHandlerFn pfnHandler, void* pCtx);
    void   Clear_Page_Handler(Paddr paPage);

    Status Add_Shadow_Hook(Paddr paTarget, const void* pHookContent,
                           HookHandlerFn pfnHandler = nullptr, void* pCtx = nullptr);

    Status Remove_Hook(Paddr paTarget);

    // Returns true when this was a hooked page's fault and has been fully
    // handled - the caller should resume the guest. ACTION_DENY handling
    // sets rVcpu.bPendingGpInject rather than injecting #GP itself: this
    // class is vendor-agnostic and has no VMCS/VMCB to write to, so the
    // vendor-specific exit handler must check that flag right after this
    // call returns true and inject #GP itself (4).
    bool Handle_Violation(const ViolationInfo& rInfo, Vcpu& rVcpu);

    // Called after a Monitor Trap Flag (MTF) or single-step trap to restore
    // the execute-only permission on a shadow-hooked page.
    //
    // The pending hook index is per-VCPU (Vcpu::u32MtfPending), so
    // concurrent violations on different LPs don't clobber each other.
    //
    // Known race (documented, not yet closed): between Handle_Violation()
    // restoring the original page and this function re-arming the shadow,
    // exactly one guest instruction runs unprotected. If an external
    // interrupt is delivered to the guest in that window, the MTF/#DB trap
    // can fire after the interrupt handler's first instruction instead of
    // the one that was actually being single-stepped, leaving the hook
    // re-armed a beat late. HyperDbg closes this by forcing external-
    // interrupt-exiting on for the duration of the restore window and
    // replaying any pending vector afterward. Not implemented here - the
    // window is one instruction wide and this is a research/debugging
    // hypervisor, not a security boundary, so the risk is accepted rather
    // than adding untested interrupt-injection coupling.
    //
    // Second known race (v8 audit, not yet closed, broader than the above):
    // the per-VCPU pending index only protects the bookkeeping - which LP's
    // restore runs next - not the underlying mapping. Every LP shares one
    // SLAT translation per GPA (there is no per-VCPU EPT/NPT hierarchy), so
    // if two LPs fault on the SAME shadow-hooked page at nearly the same
    // time, LP0's temporary "give me the real page" window and LP1's can
    // overlap: LP1 can observe LP0's read-through mapping before LP0's
    // restore re-arms it, or vice versa. Closing this needs either a
    // per-VCPU/VPID-tagged SLAT hierarchy for hooked pages (so each LP's
    // view is genuinely independent) or serializing all LPs through a
    // single page's violation/restore cycle (which would stall concurrent
    // execution on hot shared pages) - a bigger design than this pass
    // scopes for. Accepted for the same reason as the race above: this is
    // a debugging aid widening a window, not a security boundary.
    bool Handle_Mtf_Restore(Vcpu& rVcpu);

    Status Enforce_Wx(Paddr paBase, u64 u64Size);

    PagePerm Query_Permissions(Paddr paPage) const;

    // Number of currently active hooks. m_u32Count itself is the high-
    // water mark of slots ever allocated (Remove_Hook tombstones rather
    // than compacts - see Remove_Hook), not the live count, so this
    // counts bActive entries rather than returning m_u32Count directly.
    u32 Hook_Count() const;

    void Set_Handler(HookHandlerFn pfnHandler, void* pCtx);

private:
    ISlat*        m_pSlat = nullptr;
    HookEntry     m_aHooks[MAX_HOOKS] = {};
    u32           m_u32Count = 0;
    HookHandlerFn m_pfnHandler = nullptr;
    void*         m_pHandlerCtx = nullptr;
    KSPIN_LOCK    m_oLock = {};

    HookEntry* Find_Hook(Paddr paPage);
    const HookEntry* Find_Hook(Paddr paPage) const;
    u32 Find_Hook_Index(Paddr paPage) const;
    u32 Find_Free_Slot_Index() const;
};

} // namespace animus::hook
