// SPDX-License-Identifier: MIT
//
// Guard for exit-reachable code that takes a KSPIN_LOCK. Handle_Vmx_Exit/
// Handle_Svm_Exit raise to DISPATCH_LEVEL but can't lower an IRQL that
// arrived above it (guest exits while the host is mid-interrupt) - and no
// KSPIN_LOCK variant is legal above DISPATCH_LEVEL. Stop-gap, not the full
// IRQL-independent redesign known-limitations.md/roadmap.md call for:
// turns the undefined "take the lock anyway" into a loud, safe skip that
// falls through to the existing unhandled-exit teardown path.
#pragma once

#include <ntddk.h>

namespace animus::irql {

// False only when the host arrived at this exit above DISPATCH_LEVEL.
inline bool Safe_To_Lock() {
    return KeGetCurrentIrql() <= DISPATCH_LEVEL;
}

// How many times exit-path code has had to skip. Lock-free, any IRQL.
extern volatile LONG g_lUnsafeIrqlSkips;

inline void Note_Unsafe_Irql_Skip() {
    InterlockedIncrement(&g_lUnsafeIrqlSkips);
}

} // namespace animus::irql
