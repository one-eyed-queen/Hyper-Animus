// SPDX-License-Identifier: MIT
#include "lua_bindings.hpp"
#include "../dll/animus_client.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

namespace animus::lua {

namespace {

int L_Log(lua_State* pState) {
    const char* pszMsg = luaL_checkstring(pState, 1);
    printf("[lua] %s\n", pszMsg);
    return 0;
}

int L_Ping(lua_State* pState) {
    const bool bOk = client::Ping() == client::Result::OK;
    lua_pushboolean(pState, bOk);
    return 1;
}

// animus.read_memory(cr3, va, size) -> binary string, or nil on failure.
// cr3 == 0 means "current guest CR3", same as the IOCTL itself.
int L_Read_Memory(lua_State* pState) {
    const u64 u64Cr3 = static_cast<u64>(luaL_checknumber(pState, 1));
    const u64 u64Va  = static_cast<u64>(luaL_checknumber(pState, 2));
    const u32 u32Size = static_cast<u32>(luaL_checkinteger(pState, 3));

    AnimusReadGuestVirtOut oOut = {};
    if (client::Read_Guest_Virt(u64Cr3, u64Va, u32Size, oOut) != client::Result::OK) {
        lua_pushnil(pState);
        return 1;
    }
    lua_pushlstring(pState, reinterpret_cast<const char*>(oOut.aData), oOut.u32BytesRead);
    return 1;
}

// animus.write_memory(cr3, va, data) -> bool. data is a Lua string, used
// as-is (binary-safe, including embedded NULs).
int L_Write_Memory(lua_State* pState) {
    const u64 u64Cr3 = static_cast<u64>(luaL_checknumber(pState, 1));
    const u64 u64Va  = static_cast<u64>(luaL_checknumber(pState, 2));
    size_t uLen = 0;
    const char* pData = luaL_checklstring(pState, 3, &uLen);

    const bool bOk = client::Write_Guest_Virt(
        u64Cr3, u64Va, reinterpret_cast<const u8*>(pData), static_cast<u32>(uLen)) ==
        client::Result::OK;
    lua_pushboolean(pState, bOk);
    return 1;
}

} // namespace

void Register_Bindings(lua_State* pState) {
    lua_newtable(pState);

    lua_pushcfunction(pState, L_Log);          lua_setfield(pState, -2, "log");
    lua_pushcfunction(pState, L_Ping);         lua_setfield(pState, -2, "ping");
    lua_pushcfunction(pState, L_Read_Memory);  lua_setfield(pState, -2, "read_memory");
    lua_pushcfunction(pState, L_Write_Memory); lua_setfield(pState, -2, "write_memory");

    lua_setglobal(pState, "animus");
}

} // namespace animus::lua
