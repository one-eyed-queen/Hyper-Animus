// SPDX-License-Identifier: MIT
//
// The animus.* table a loaded script sees. Deliberately small - log,
// ping, read_memory, write_memory - not the full roadmap surface
// (set_breakpoint, on_exit, disasm, ...). Those need more host-side
// plumbing (the event-loop thread draining exit traces/hook violations
// into Lua callbacks) that doesn't exist yet; adding the Lua-side
// function now with nothing real behind it would just be a different
// shape of the same "fake it" problem.
#pragma once

struct lua_State;

namespace animus::lua {

// Creates the "animus" global table and fills in the bindings below.
// Called once by LuaHost::Init - a script never calls this itself.
void Register_Bindings(lua_State* pState);

} // namespace animus::lua
