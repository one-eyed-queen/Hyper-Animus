// SPDX-License-Identifier: MIT
#include "lua_bindings.hpp"
#include "../dll/animus_client.hpp"
#include "../core/debug/ktrap_frame.hpp"
#include <cstdio>
#include <cstring>

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

namespace animus::lua {

namespace {

// The on_stop/on_exit callback is stored under a fixed key in the
// *calling lua_State's own* LUA_REGISTRYINDEX table, not a C++ global -
// every lua_State has its own independent registry, so this is
// automatically per-script with zero extra bookkeeping. (An earlier
// version of this file used a single global int ref instead, which
// quietly broke the moment more than one lua_State existed - e.g. the
// TUI's tui_commands.cpp loading several plugins at once, each with
// its own LuaHost. Fixed before that landed, not after.)
constexpr char ON_STOP_REGISTRY_KEY[] = "animus_on_stop";
constexpr char ON_EXIT_REGISTRY_KEY[] = "animus_on_exit";

void Push_Hex_U64(lua_State* pState, u64 u64Value) {
    char acBuf[2 + 16 + 1];
    snprintf(acBuf, sizeof(acBuf), "0x%016llx", static_cast<unsigned long long>(u64Value));
    lua_pushstring(pState, acBuf);
}

// Same vocabulary as `hwbp set` in animus_cli.cpp's Do_HwBp - duplicated
// here rather than shared because the CLI's versions are file-local
// statics, not because the mapping differs.
u32 Bp_Cond_From_Text(const char* pszText) {
    if (!strcmp(pszText, "exec"))      return ANIMUS_BP_EXEC;
    if (!strcmp(pszText, "write"))     return ANIMUS_BP_WRITE;
    if (!strcmp(pszText, "io"))        return ANIMUS_BP_IO;
    if (!strcmp(pszText, "read"))      return ANIMUS_BP_RW;
    if (!strcmp(pszText, "readwrite")) return ANIMUS_BP_RW;
    if (!strcmp(pszText, "rw"))        return ANIMUS_BP_RW;
    return 0xFFFFFFFFu;
}

u32 Bp_Len_From_Text(const char* pszText) {
    if (!strcmp(pszText, "1")) return ANIMUS_BP_LEN_1;
    if (!strcmp(pszText, "2")) return ANIMUS_BP_LEN_2;
    if (!strcmp(pszText, "4")) return ANIMUS_BP_LEN_4;
    if (!strcmp(pszText, "8")) return ANIMUS_BP_LEN_8;
    return 0xFFFFFFFFu;
}

// Same r/w/x-letters convention as animus_cli.cpp's Hook_Perms_From_Text
// (duplicated for the same file-local-static reason as the bp helpers
// above). 0xFF means "bad string", not "no permissions" - Hook_Add
// with 0 perms is a real (if useless) thing to ask for.
u8 Hook_Perms_From_Text(const char* pszText) {
    u8 u8Perms = 0;
    for (const char* p = pszText; *p; ++p) {
        switch (*p) {
        case 'r': u8Perms |= 1u; break;
        case 'w': u8Perms |= 2u; break;
        case 'x': u8Perms |= 4u; break;
        default:  return 0xFFu;
        }
    }
    return u8Perms;
}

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

// animus.read_register(vcpu, name) -> hex string, or nil if name is
// unknown or the IOCTL fails. Returned as a string, not a number -
// LuaJIT's default number type is a double, which can't hold a full
// 64-bit address without losing low bits.
int L_Read_Register(lua_State* pState) {
    const u32 u32Vcpu = static_cast<u32>(luaL_checkinteger(pState, 1));
    const char* pszName = luaL_checkstring(pState, 2);

    u8 aBuf[ANIMUS_TRAP_FRAME_SIZE] = {};
    if (client::Get_Trap_Frame(u32Vcpu, aBuf) != client::Result::OK) {
        lua_pushnil(pState);
        return 1;
    }
    const auto& f = *reinterpret_cast<const debug::KtrapFrame*>(aBuf);

    u64 u64Value = 0;
    if      (!strcmp(pszName, "rax")) u64Value = f.Rax;
    else if (!strcmp(pszName, "rbx")) u64Value = f.Rbx;
    else if (!strcmp(pszName, "rcx")) u64Value = f.Rcx;
    else if (!strcmp(pszName, "rdx")) u64Value = f.Rdx;
    else if (!strcmp(pszName, "rsi")) u64Value = f.Rsi;
    else if (!strcmp(pszName, "rdi")) u64Value = f.Rdi;
    else if (!strcmp(pszName, "rbp")) u64Value = f.Rbp;
    else if (!strcmp(pszName, "rsp")) u64Value = f.Rsp;
    else if (!strcmp(pszName, "r8"))  u64Value = f.R8;
    else if (!strcmp(pszName, "r9"))  u64Value = f.R9;
    else if (!strcmp(pszName, "r10")) u64Value = f.R10;
    else if (!strcmp(pszName, "r11")) u64Value = f.R11;
    else if (!strcmp(pszName, "rip")) u64Value = f.Rip;
    else if (!strcmp(pszName, "eflags")) u64Value = f.EFlags;
    // r12-r15: not in KTRAP_FRAME - see gdb_dispatch.cpp's Handle_Read_Regs
    // for the same gap on the GDB side.
    else {
        lua_pushnil(pState);
        return 1;
    }

    Push_Hex_U64(pState, u64Value);
    return 1;
}

// animus.set_breakpoint(slot, vcpu, type, len, addr, [condition]) -> bool
// type: "exec"|"write"|"io"|"rw"; len (ignored for "exec"): "1"|"2"|"4"|"8".
int L_Set_Breakpoint(lua_State* pState) {
    const u32 u32Slot = static_cast<u32>(luaL_checkinteger(pState, 1));
    const u32 u32Vcpu = static_cast<u32>(luaL_checkinteger(pState, 2));
    const u32 u32Cond = Bp_Cond_From_Text(luaL_checkstring(pState, 3));
    const u32 u32Len   = Bp_Len_From_Text(luaL_checkstring(pState, 4));
    const u64 u64Addr  = static_cast<u64>(luaL_checknumber(pState, 5));
    const char* pszExpr = lua_gettop(pState) >= 6 ? luaL_checkstring(pState, 6) : nullptr;

    if (u32Cond == 0xFFFFFFFFu || u32Len == 0xFFFFFFFFu) {
        lua_pushboolean(pState, false);
        return 1;
    }

    const bool bOk = client::Set_Hw_Bp(u32Slot, u32Cond, u32Len, u32Vcpu, u64Addr, pszExpr) ==
        client::Result::OK;
    lua_pushboolean(pState, bOk);
    return 1;
}

int L_Clear_Breakpoint(lua_State* pState) {
    const u32 u32Slot = static_cast<u32>(luaL_checkinteger(pState, 1));
    const u32 u32Vcpu = static_cast<u32>(luaL_checkinteger(pState, 2));
    const bool bOk = client::Clear_Hw_Bp(u32Slot, u32Vcpu) == client::Result::OK;
    lua_pushboolean(pState, bOk);
    return 1;
}

// animus.on_stop(function(reason, rip, cr3) ... end) - registers the
// callback the event loop (lua_event_loop.cpp) calls on every non-
// timeout Wait_For_Event. Replaces any previously registered callback
// for this script - see ON_STOP_REGISTRY_KEY's comment on why that's
// per-lua_State, not process-wide.
int L_On_Stop(lua_State* pState) {
    luaL_checktype(pState, 1, LUA_TFUNCTION);
    lua_setfield(pState, LUA_REGISTRYINDEX, ON_STOP_REGISTRY_KEY);
    return 0;
}

// animus.hook_page(gpa, perms) -> bool. perms is "r"/"w"/"x" letters,
// same as the CLI's `hook add` command. Violations arrive through
// animus.on_exit, not a separate per-hook callback.
int L_Hook_Page(lua_State* pState) {
    const u64 u64Gpa = static_cast<u64>(luaL_checknumber(pState, 1));
    const u8 u8Perms = Hook_Perms_From_Text(luaL_checkstring(pState, 2));
    if (u8Perms == 0xFFu) {
        lua_pushboolean(pState, false);
        return 1;
    }
    lua_pushboolean(pState, client::Hook_Add(u64Gpa, u8Perms) == client::Result::OK);
    return 1;
}

int L_Unhook_Page(lua_State* pState) {
    const u64 u64Gpa = static_cast<u64>(luaL_checknumber(pState, 1));
    lua_pushboolean(pState, client::Hook_Del(u64Gpa) == client::Result::OK);
    return 1;
}

// animus.exit_trace_enable(enabled, [pid]) -> bool. Must be called
// before animus.on_exit will ever see anything - the driver doesn't
// record exit trace entries at all until this is on. pid == 0 (or
// omitted) means "all processes," same as the IOCTL's own default.
int L_Exit_Trace_Enable(lua_State* pState) {
    AnimusExitTraceSetIn oIn = {};
    oIn.u32Enabled = lua_toboolean(pState, 1) ? 1u : 0u;
    oIn.u64TargetPid = lua_gettop(pState) >= 2 ?
        static_cast<u64>(luaL_checknumber(pState, 2)) : 0;
    lua_pushboolean(pState, client::Set_Exit_Trace(oIn) == client::Result::OK);
    return 1;
}

// animus.on_exit(function(tsc, rip, cr3, pid, core, vendor, reason) ... end)
int L_On_Exit(lua_State* pState) {
    luaL_checktype(pState, 1, LUA_TFUNCTION);
    lua_setfield(pState, LUA_REGISTRYINDEX, ON_EXIT_REGISTRY_KEY);
    return 0;
}

// animus.cpuid_filter(leaf, subleaf, eax, ebx, ecx, edx, mask, [pid]) -> bool
// mask is ANIMUS_CPUID_MASK_* bits - animus.MASK_EAX etc below.
int L_Cpuid_Filter(lua_State* pState) {
    AnimusCpuidFilterIn oIn = {};
    oIn.u32Leaf    = static_cast<u32>(luaL_checkinteger(pState, 1));
    oIn.u32Subleaf = static_cast<u32>(luaL_checkinteger(pState, 2));
    oIn.u32Eax     = static_cast<u32>(luaL_checkinteger(pState, 3));
    oIn.u32Ebx     = static_cast<u32>(luaL_checkinteger(pState, 4));
    oIn.u32Ecx     = static_cast<u32>(luaL_checkinteger(pState, 5));
    oIn.u32Edx     = static_cast<u32>(luaL_checkinteger(pState, 6));
    oIn.u32Mask    = static_cast<u32>(luaL_checkinteger(pState, 7));
    if (lua_gettop(pState) >= 8)
        oIn.u64TargetPid = static_cast<u64>(luaL_checknumber(pState, 8));

    lua_pushboolean(pState, client::Cpuid_Filter(oIn) == client::Result::OK);
    return 1;
}

// animus.msr_intercept(msr, type, [clear]) -> bool. type: "read"|"write"|"both".
// Same vocabulary as the CLI's `msr` command.
int L_Msr_Intercept(lua_State* pState) {
    const u32 u32Msr = static_cast<u32>(luaL_checkinteger(pState, 1));
    const char* pszType = luaL_checkstring(pState, 2);

    u32 u32Flags = 0;
    if      (!strcmp(pszType, "read"))  u32Flags = ANIMUS_MSR_READ;
    else if (!strcmp(pszType, "write")) u32Flags = ANIMUS_MSR_WRITE;
    else if (!strcmp(pszType, "both"))  u32Flags = ANIMUS_MSR_READ | ANIMUS_MSR_WRITE;
    else {
        lua_pushboolean(pState, false);
        return 1;
    }
    if (lua_gettop(pState) >= 3 && lua_toboolean(pState, 3))
        u32Flags |= ANIMUS_MSR_CLEAR;

    lua_pushboolean(pState, client::Msr_Intercept(u32Msr, u32Flags) == client::Result::OK);
    return 1;
}

// animus.process_track(pid) / process_untrack(pid) -> bool. Wraps the
// PID<->CR3 resolver (core/process/process_track.hpp) - already had a
// client:: wrapper (Track_Process/Untrack_Process) before this file
// existed, just never a Lua binding.
int L_Process_Track(lua_State* pState) {
    const u64 u64Pid = static_cast<u64>(luaL_checknumber(pState, 1));
    lua_pushboolean(pState, client::Track_Process(u64Pid) == client::Result::OK);
    return 1;
}

int L_Process_Untrack(lua_State* pState) {
    const u64 u64Pid = static_cast<u64>(luaL_checknumber(pState, 1));
    lua_pushboolean(pState, client::Untrack_Process(u64Pid) == client::Result::OK);
    return 1;
}

// animus.process_list() -> array of {pid=, cr3=, resolved=} tables.
int L_Process_List(lua_State* pState) {
    AnimusProcessListOut oOut = {};
    if (client::Query_Process_List(oOut) != client::Result::OK) {
        lua_pushnil(pState);
        return 1;
    }
    lua_newtable(pState);
    for (u32 i = 0; i < oOut.u32Count; ++i) {
        lua_newtable(pState);
        Push_Hex_U64(pState, oOut.aEntries[i].u64Pid);  lua_setfield(pState, -2, "pid");
        Push_Hex_U64(pState, oOut.aEntries[i].u64Cr3);  lua_setfield(pState, -2, "cr3");
        lua_pushboolean(pState, oOut.aEntries[i].u32Resolved != 0);
        lua_setfield(pState, -2, "resolved");
        lua_rawseti(pState, -2, i + 1);
    }
    return 1;
}

} // namespace

// Called only from the event-loop thread, and only after LuaHost's
// initial Run_File has returned on the main thread - see lua_main.cpp's
// comment on why that ordering makes this the sole thread touching
// pState from this point on.
void Invoke_On_Stop(lua_State* pState, u32 u32Reason, u64 u64Rip, u64 u64Cr3) {
    lua_getfield(pState, LUA_REGISTRYINDEX, ON_STOP_REGISTRY_KEY);
    if (!lua_isfunction(pState, -1)) {
        lua_pop(pState, 1);
        return;
    }
    lua_pushinteger(pState, static_cast<lua_Integer>(u32Reason));
    Push_Hex_U64(pState, u64Rip);
    Push_Hex_U64(pState, u64Cr3);
    if (lua_pcall(pState, 3, 0, 0) != 0) {
        printf("[lua] on_stop callback error: %s\n", lua_tostring(pState, -1));
        lua_pop(pState, 1);
    }
}

bool Has_On_Stop_Callback(lua_State* pState) {
    lua_getfield(pState, LUA_REGISTRYINDEX, ON_STOP_REGISTRY_KEY);
    const bool bHas = lua_isfunction(pState, -1);
    lua_pop(pState, 1);
    return bHas;
}

// Same threading rule as Invoke_On_Stop - event-loop thread only, after
// Run_File has returned.
void Invoke_On_Exit(lua_State* pState, const AnimusExitTraceEntryOut& rEntry) {
    lua_getfield(pState, LUA_REGISTRYINDEX, ON_EXIT_REGISTRY_KEY);
    if (!lua_isfunction(pState, -1)) {
        lua_pop(pState, 1);
        return;
    }
    Push_Hex_U64(pState, rEntry.u64Tsc);
    Push_Hex_U64(pState, rEntry.u64Rip);
    Push_Hex_U64(pState, rEntry.u64Cr3);
    Push_Hex_U64(pState, rEntry.u64Pid);
    lua_pushinteger(pState, static_cast<lua_Integer>(rEntry.u32CoreId));
    lua_pushinteger(pState, static_cast<lua_Integer>(rEntry.u32Vendor));
    lua_pushinteger(pState, static_cast<lua_Integer>(rEntry.u32Reason));
    if (lua_pcall(pState, 7, 0, 0) != 0) {
        printf("[lua] on_exit callback error: %s\n", lua_tostring(pState, -1));
        lua_pop(pState, 1);
    }
}

bool Has_On_Exit_Callback(lua_State* pState) {
    lua_getfield(pState, LUA_REGISTRYINDEX, ON_EXIT_REGISTRY_KEY);
    const bool bHas = lua_isfunction(pState, -1);
    lua_pop(pState, 1);
    return bHas;
}

void Register_Bindings(lua_State* pState) {
    lua_newtable(pState);

    lua_pushcfunction(pState, L_Log);             lua_setfield(pState, -2, "log");
    lua_pushcfunction(pState, L_Ping);            lua_setfield(pState, -2, "ping");
    lua_pushcfunction(pState, L_Read_Memory);     lua_setfield(pState, -2, "read_memory");
    lua_pushcfunction(pState, L_Write_Memory);    lua_setfield(pState, -2, "write_memory");
    lua_pushcfunction(pState, L_Read_Register);   lua_setfield(pState, -2, "read_register");
    lua_pushcfunction(pState, L_Set_Breakpoint);  lua_setfield(pState, -2, "set_breakpoint");
    lua_pushcfunction(pState, L_Clear_Breakpoint);lua_setfield(pState, -2, "clear_breakpoint");
    lua_pushcfunction(pState, L_On_Stop);         lua_setfield(pState, -2, "on_stop");
    lua_pushcfunction(pState, L_Hook_Page);       lua_setfield(pState, -2, "hook_page");
    lua_pushcfunction(pState, L_Unhook_Page);     lua_setfield(pState, -2, "unhook_page");
    lua_pushcfunction(pState, L_Exit_Trace_Enable);lua_setfield(pState, -2, "exit_trace_enable");
    lua_pushcfunction(pState, L_On_Exit);         lua_setfield(pState, -2, "on_exit");
    lua_pushcfunction(pState, L_Cpuid_Filter);    lua_setfield(pState, -2, "cpuid_filter");
    lua_pushcfunction(pState, L_Msr_Intercept);   lua_setfield(pState, -2, "msr_intercept");
    lua_pushcfunction(pState, L_Process_Track);   lua_setfield(pState, -2, "process_track");
    lua_pushcfunction(pState, L_Process_Untrack); lua_setfield(pState, -2, "process_untrack");
    lua_pushcfunction(pState, L_Process_List);    lua_setfield(pState, -2, "process_list");

    lua_pushinteger(pState, ANIMUS_CPUID_MASK_EAX); lua_setfield(pState, -2, "MASK_EAX");
    lua_pushinteger(pState, ANIMUS_CPUID_MASK_EBX); lua_setfield(pState, -2, "MASK_EBX");
    lua_pushinteger(pState, ANIMUS_CPUID_MASK_ECX); lua_setfield(pState, -2, "MASK_ECX");
    lua_pushinteger(pState, ANIMUS_CPUID_MASK_EDX); lua_setfield(pState, -2, "MASK_EDX");

    lua_setglobal(pState, "animus");
}

} // namespace animus::lua
