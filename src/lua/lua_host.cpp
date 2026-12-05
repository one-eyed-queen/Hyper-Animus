// SPDX-License-Identifier: MIT
#include "lua_host.hpp"
#include "lua_bindings.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
}

namespace animus::lua {

LuaHost::~LuaHost() { Destroy(); }

bool LuaHost::Init() {
    if (m_pState) return true;   // already up - Init is idempotent, not a reset

    m_pState = luaL_newstate();
    if (!m_pState) return false;

    luaL_openlibs(m_pState);
    Register_Bindings(m_pState);
    return true;
}

void LuaHost::Destroy() {
    if (m_pState) {
        lua_close(m_pState);
        m_pState = nullptr;
    }
}

bool LuaHost::Run_File(const char* pszPath, std::string& rError) {
    if (!m_pState) {
        rError = "LuaHost not initialized";
        return false;
    }

    if (luaL_loadfile(m_pState, pszPath) != 0) {
        rError = lua_tostring(m_pState, -1);
        lua_pop(m_pState, 1);
        return false;
    }

    if (lua_pcall(m_pState, 0, 0, 0) != 0) {
        rError = lua_tostring(m_pState, -1);
        lua_pop(m_pState, 1);
        return false;
    }

    return true;
}

} // namespace animus::lua
