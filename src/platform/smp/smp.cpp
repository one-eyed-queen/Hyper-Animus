// SPDX-License-Identifier: MIT
#include "smp.hpp"
#include "../wdk_compat.hpp"
#include "../../platform/codex/codex.hpp"

namespace animus::smp {

u32 Get_Lp_Count() {
    return static_cast<u32>(KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS));
}

namespace {

struct BroadcastCtx {
    DpcFn   pfnCallback;
    void*   pArg;
    Status* aResults;
};

KDEFERRED_ROUTINE Dpc_Routine;

VOID Dpc_Routine(
    _In_     PKDPC  pDpc,
    _In_opt_ PVOID  pDeferredContext,
    _In_opt_ PVOID  pSystemArg1,
    _In_opt_ PVOID  pSystemArg2)
{
    UNREFERENCED_PARAMETER(pDpc);
    UNREFERENCED_PARAMETER(pSystemArg2);

    auto* pCtx  = static_cast<BroadcastCtx*>(pDeferredContext);
    const u32 u32Lp = KeGetCurrentProcessorNumberEx(nullptr);

    ANIMUS_DEBUG("DPC on LP %u", u32Lp);

    const Status eResult = pCtx->pfnCallback(u32Lp, pCtx->pArg);

    if (pCtx->aResults)
        pCtx->aResults[u32Lp] = eResult;

    // Required: tell KeGenericCallDpc this LP is done so the caller unblocks.
    KeSignalCallDpcDone(pSystemArg1);
}

} // namespace

void Broadcast_Dpc(DpcFn pfnCallback, void* pArg, Status* aResults) {
    PAGED_CODE();

    const u32 u32Lps = Get_Lp_Count();

    if (aResults) {
        for (u32 i = 0; i < u32Lps; ++i)
            aResults[i] = Status::FAILED;
    }

    BroadcastCtx oCtx = {};
    oCtx.pfnCallback = pfnCallback;
    oCtx.pArg        = pArg;
    oCtx.aResults    = aResults;

    ANIMUS_DEBUG("broadcasting DPC to %u LPs", u32Lps);

    KeGenericCallDpc(Dpc_Routine, &oCtx);

    ANIMUS_DEBUG("DPC broadcast complete (%u LPs)", u32Lps);
}

} // namespace animus::smp
