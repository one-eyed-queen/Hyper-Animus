// SPDX-License-Identifier: MIT
//
// vendor-neutral VM-exit dispatcher. Backends normalize the raw exit
// to an ExitReason, then call here.
#pragma once

#include "../vcpu.hpp"
#include "exit_reason.hpp"

namespace animus {

// Returns true to resume the guest, false to tear the vcpu down.
bool Dispatch_Exit(Vcpu& oVcpu, ExitReason eReason);

} // namespace animus
