// SPDX-License-Identifier: MIT
//
// Hypercall dispatch infrastructure.
//
// Provides a numbered hypercall interface for VMCALL (Intel) / VMMCALL (AMD).
// A magic-key register disambiguates Animus hypercalls from stray guest
// VMCALL instructions - unrecognised calls are handled as teardown (backwards
// compatibility with the original unconditional-teardown behaviour).
//
// Design influenced by HyperDbg's VMCALL dispatch (paraphrased, not copied).
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"
#include "../../shared/vendor_id.hpp"
#include "../../platform/cpu/vendor_detect.hpp"
#include "../slat.hpp"

namespace animus::hcall {

// Magic key placed in RCX by the caller before VMCALL/VMMCALL.
// If RCX != HYPERCALL_KEY the exit handler falls through to teardown,
// preserving backwards compatibility with code that issues a bare VMCALL.
constexpr u64 HYPERCALL_KEY = 0x414E494D'55534843ull;  // "ANIMUSHC" in ASCII

// Hypercall numbers (RDX).
enum HypercallId : u64 {
    HC_TEARDOWN      = 0,   // graceful de-virtualise (same as bare VMCALL)
    HC_PING          = 1,   // health-check: returns HYPERCALL_KEY in RAX
    HC_QUERY_FEATURE = 2,   // R8=feature id -> RAX=1 supported, 0 not
    HC_FLUSH_EPT     = 3,   // invalidate all EPT/NPT TLB entries
    HC_HOOK_PAGE     = 4,   // R8=GPA, R9=perm byte -> set page permissions
    HC_UNHOOK_PAGE   = 5,   // R8=GPA -> restore identity map + RWX

    HC_MAX_BUILTIN   = 63,
    HC_EXTENSION_BASE = 64,  // 64..1023 reserved for future extension
};

// Feature IDs for HC_QUERY_FEATURE.
enum FeatureId : u64 {
    FEAT_EPT           = 0,
    FEAT_NPT           = 1,
    FEAT_VPID          = 2,
    FEAT_SHADOW_HOOKS  = 3,
    FEAT_TSC_OFFSET    = 4,
    FEAT_CR_SHADOW     = 5,
    FEAT_DR_SHADOW     = 6,
    FEAT_PREEMPT_TIMER = 7,
};

// Result stored in guest RAX after a hypercall completes.
enum HypercallResult : u64 {
    HCR_OK              = 0,
    HCR_INVALID_CODE    = 1,
    HCR_INVALID_PARAM   = 2,
    HCR_NOT_SUPPORTED   = 3,
    HCR_FAILED          = 4,
};

// Decoded hypercall parameters (filled by the exit handler from guest GP regs).
struct HypercallContext {
    u64 u64Key;     // RCX - must equal HYPERCALL_KEY
    u64 u64Code;    // RDX - HypercallId
    u64 u64Param1;  // R8
    u64 u64Param2;  // R9
};

// Dispatch a decoded hypercall. Returns the result to place in guest RAX.
// bTeardown is set true if the caller should exit the VM (HC_TEARDOWN or
// unrecognised key).
//
// pSlat, pHookMgr may be null if the backend has no SLAT/hooks.
// ISlat is animus::ISlat (core/slat.hpp, included above); the old
// hcall-local forward declaration shadowed it and left the inline
// Dispatch body calling through an incomplete type.

} // namespace animus::hcall

namespace animus::hook { class HookManager; }

namespace animus::hcall {

// Issuing side of HC_FLUSH_EPT, for forcing a specific LP to actually flush
// its cached SLAT translations rather than merely requesting one (see
// ISlat::Request_Invalidate()'s comment, and HookManager::Remove_Hook,
// which is the reason this exists). Defined in vmx_asm.asm / svm_asm.asm -
// VMCALL/VMMCALL always cause a VM exit, so by the time either returns,
// this exact LP's root-mode exit handler has already run the real
// INVEPT/TLB_CONTROL flush for this LP via the HC_FLUSH_EPT case below.
// Callable from guest (non-root) context on any thread, including from
// inside a DPC callback (smp::Broadcast_Dpc broadcasts this to every LP).
extern "C" u64 Asm_Vmcall_Flush_Ept();
extern "C" u64 Asm_Vmmcall_Flush_Npt();

inline u64 Flush_Slat_On_This_Lp() {
    return (cpu::Detect_Vendor() == Vendor::AMD) ? Asm_Vmmcall_Flush_Npt()
                                                  : Asm_Vmcall_Flush_Ept();
}

inline HypercallResult Dispatch(const HypercallContext& rCtx, bool& rbTeardown,
                                ISlat* pSlat, hook::HookManager* pHookMgr) {
    rbTeardown = false;

    if (rCtx.u64Code == HC_TEARDOWN) {
        rbTeardown = true;
        return HCR_OK;
    }

    switch (rCtx.u64Code) {

    case HC_PING:
        return HCR_OK;

    case HC_QUERY_FEATURE:
        switch (static_cast<FeatureId>(rCtx.u64Param1)) {
        case FEAT_EPT:
        case FEAT_NPT:
            return (pSlat != nullptr) ? HCR_OK : HCR_NOT_SUPPORTED;
        case FEAT_SHADOW_HOOKS:
            return (pHookMgr != nullptr) ? HCR_OK : HCR_NOT_SUPPORTED;
        case FEAT_VPID:
        case FEAT_TSC_OFFSET:
        case FEAT_CR_SHADOW:
        case FEAT_DR_SHADOW:
            return HCR_OK;
        default:
            return HCR_NOT_SUPPORTED;
        }

    case HC_FLUSH_EPT:
        if (pSlat) {
            // Hypercalls are dispatched from the VM-exit body, so the local
            // flush is legal. It is also not sufficient for the advertised
            // "invalidate all" semantics: each LP caches its own SLAT
            // translations, so bump the shared generation and let every LP
            // drop its copy on its next exit.
            pSlat->Request_Invalidate();
            pSlat->Invalidate();
            return HCR_OK;
        }
        return HCR_NOT_SUPPORTED;

    case HC_HOOK_PAGE:
        if (pHookMgr) {
            const Paddr paPage = static_cast<Paddr>(rCtx.u64Param1);
            const auto ePerm   = static_cast<hook::PagePerm>(rCtx.u64Param2 & 0x7);
            Status e = pHookMgr->Set_Page_Permissions(paPage, ePerm);
            return (e == Status::OK) ? HCR_OK : HCR_FAILED;
        }
        return HCR_NOT_SUPPORTED;

    case HC_UNHOOK_PAGE:
        // Not reachable from here (v8 audit, SLAT-invalidation finding):
        // Remove_Hook frees shadow-hook memory, and doing that safely needs
        // every LP to synchronously acknowledge a SLAT flush first
        // (HookManager::Remove_Hook -> smp::Broadcast_Dpc), which asserts
        // PASSIVE_LEVEL. Dispatch() runs from inside the VM-exit handler at
        // DISPATCH_LEVEL, where broadcasting DPCs - and freeing non-paged
        // memory at all - is not legal. Go through the IOCTL path instead.
        return HCR_NOT_SUPPORTED;

    default:
        return HCR_INVALID_CODE;
    }
}

} // namespace animus::hcall
