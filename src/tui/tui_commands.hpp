// SPDX-License-Identifier: MIT
//
// The TUI's own command surface: policy, plugin, attach, status, help,
// quit. Deliberately NOT a reimplementation of AnimusCli.exe's ~30
// memory/register/breakpoint/hook/cpuid/msr commands - that's a
// separate, already-working tool; duplicating its command table here
// would be exactly the kind of "forked source of truth" this codebase
// avoids elsewhere. Run both side by side.
#pragma once

#include <string>

namespace animus::tui {

// Parses and executes one command line already read from stdin.
// Returns false only for "quit" - the main loop's signal to stop.
// Any other outcome, including an unrecognized command, just prints
// something and returns true.
bool Execute_Command(const std::string& rLine);

// Stops every loaded plugin's event loop and tears down its LuaHost.
// Call once before the process exits - without this, a plugin's
// LuaEventLoop thread is still running when main() returns, and an
// std::thread destructor running on a still-joinable thread calls
// std::terminate.
void Shutdown_Plugins();

} // namespace animus::tui
