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

#include "../shared/types.hpp"

struct lua_State;

namespace animus::lua {

// Creates the "animus" global table and fills in the bindings below.
// Called once by LuaHost::Init - a script never calls this itself.
void Register_Bindings(lua_State* pState);

// Invokes the animus.on_stop callback registered via that binding, if
// any. Called by LuaEventLoop (lua_event_loop.cpp) - not meant to be
// called from anywhere that might race with it (see that file's
// threading comment).
void Invoke_On_Stop(lua_State* pState, u32 u32Reason, u64 u64Rip, u64 u64Cr3);

// True once a script has called animus.on_stop at least once - lets a
// caller skip starting LuaEventLoop when there's nothing to deliver to.
bool Has_On_Stop_Callback();

} // namespace animus::lua
