// SPDX-License-Identifier: MIT
//
// Auto-escalate: a tracked process that goes on to load Animus.dll
// itself is treated as a signal to bump it straight to FULL policy,
// without the operator having to notice and do it by hand. Built on
// driver/process_notify.cpp's image-load detection, drained the same
// way the Lua event loop drains Wait_For_Event/exit traces.
#pragma once

namespace animus::tui {

// Call periodically from the main command loop. No-op if the driver
// isn't loaded yet or has nothing buffered.
void Poll_Auto_Escalate();

} // namespace animus::tui
