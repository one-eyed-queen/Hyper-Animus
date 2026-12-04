// SPDX-License-Identifier: MIT
//
// symmetric multi-processing helpers.
//
// Get_Lp_Count()  - number of logical processors present
// Broadcast_Dpc() - run a callback on every LP synchronously via KeGenericCallDpc
//
// The DPC routine calls KeSignalCallDpcDone so the caller blocks until every LP
// has finished. Callbacks return Status so per-LP results are propagated.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::smp {

// Callback signature for Broadcast_Dpc. Called on each LP at DISPATCH_LEVEL.
// Return Status::OK on success; any other value marks this LP as failed.
using DpcFn = Status (*)(u32 u32LpIndex, void* pArg);

u32 Get_Lp_Count();

// Run pfnCallback(lpIndex, pArg) on every LP at DISPATCH_LEVEL. The return
// value from each LP is written into aResults[lpIndex]. Blocks until all LPs
// have returned. aResults may be nullptr if you don't need per-LP status.
// Must be called at PASSIVE_LEVEL.
void Broadcast_Dpc(DpcFn pfnCallback, void* pArg, Status* aResults);

} // namespace animus::smp
