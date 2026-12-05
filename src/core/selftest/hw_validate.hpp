// SPDX-License-Identifier: MIT
//
// Hardware-validation selftest checks (ANIMUS_SELFTEST_HARDWARE). Unlike
// decoder/expr/shapeshift these touch real hardware - CPU probe, an
// enable/disable cycle, EPT/NPT build, plus shadow-hook and hypercall
// checks once the hypervisor is actually running. Some are gated on
// Is_Running() for correctness, not just caution - see hw_validate.cpp.
#pragma once

#include "../../shared/types.hpp"

namespace animus::selftest {

// bSkipped true = precondition not met, didn't run; bOk meaningless then.
// bOk only matters when bSkipped is false. pszName e.g. "hw.vendor_probe".
using HwReportFn = void (*)(void* pCtx, bool bSkipped, bool bOk, const char* pszName);

// Runs every hw.* check once, reports each via pfnReport. PASSIVE_LEVEL
// only (PAGED_CODE() asserts it) - some checks pin affinity or call
// Remove_Hook, both PASSIVE_LEVEL-only.
void Run_Hardware_Checks(void* pCtx, HwReportFn pfnReport);

} // namespace animus::selftest
