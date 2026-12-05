// SPDX-License-Identifier: MIT
//
// LuaJIT state management: load a script, run it, report errors. User-
// mode only, never runs in the driver or an exit handler - see
// lua_bindings.hpp for the actual animus.* API surface a script sees.
//
// Written against deps/luajit's README - not verified to compile
// (nothing in this environment has LuaJIT's headers/lib to link
// against).
#pragma once

#include "../shared/types.hpp"
#include <string>

struct lua_State;

namespace animus::lua {

class LuaHost {
public:
    ~LuaHost();

    // Opens a fresh lua_State, loads the standard library, and registers
    // the animus.* bindings (see lua_bindings.cpp's Register_Bindings).
    bool Init();
    void Destroy();

    // Loads and immediately runs pszPath. A script error (syntax or
    // runtime) fills rError and returns false - it does not throw and
    // does not kill the host process.
    bool Run_File(const char* pszPath, std::string& rError);

    lua_State* Raw() { return m_pState; }

private:
    lua_State* m_pState = nullptr;
};

} // namespace animus::lua
