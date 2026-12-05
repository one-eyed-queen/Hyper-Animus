// SPDX-License-Identifier: MIT
//
// The animus.* table a loaded script sees. Still not the full roadmap
// surface (no disasm, cpuid_filter, msr_intercept, process_track) -
// each of those needs its own real wiring, not a batch of hollow stubs.
#pragma once

#include "../shared/types.hpp"

struct lua_State;
struct AnimusExitTraceEntryOut;

namespace animus::lua {

// Creates the "animus" global table and fills in the bindings below.
// Called once by LuaHost::Init - a script never calls this itself.
void Register_Bindings(lua_State* pState);

// Invokes the animus.on_stop / animus.on_exit callback registered via
// that binding, if any. Called by LuaEventLoop (lua_event_loop.cpp) -
// not meant to be called from anywhere that might race with it (see
// that file's threading comment).
void Invoke_On_Stop(lua_State* pState, u32 u32Reason, u64 u64Rip, u64 u64Cr3);
void Invoke_On_Exit(lua_State* pState, const AnimusExitTraceEntryOut& rEntry);

// True once a script has called the matching on_* binding at least
// once - lets a caller skip the matching poll/drain when there's
// nothing to deliver to.
bool Has_On_Stop_Callback();
bool Has_On_Exit_Callback();

} // namespace animus::lua
