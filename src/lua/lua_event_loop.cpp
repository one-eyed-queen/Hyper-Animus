// SPDX-License-Identifier: MIT
#include "lua_event_loop.hpp"
#include "lua_bindings.hpp"
#include "../dll/animus_client.hpp"

namespace animus::lua {

LuaEventLoop::~LuaEventLoop() { Stop(); }

void LuaEventLoop::Start(lua_State* pState) {
    if (m_bRunning.exchange(true)) return;   // already running
    m_oThread = std::thread(&LuaEventLoop::Run, this, pState);
}

void LuaEventLoop::Stop() {
    m_bRunning = false;
    if (m_oThread.joinable()) m_oThread.join();
}

void LuaEventLoop::Run(lua_State* pState) {
    // 250ms, same poll interval gdb_dispatch.cpp's Handle_Continue uses
    // for the same Wait_For_Event call - not a protocol requirement,
    // just how fast Stop() can take effect.
    while (m_bRunning) {
        AnimusWaitEventOut oStop = {};
        if (client::Wait_For_Event(250, oStop) == client::Result::OK && !oStop.u32TimedOut)
            Invoke_On_Stop(pState, oStop.u32Reason, oStop.u64Rip, oStop.u64Cr3);

        if (!Has_On_Exit_Callback(pState)) continue;
        AnimusExitTraceDrainOut oDrain = {};
        if (client::Drain_Exit_Trace(oDrain) == client::Result::OK) {
            for (u32 i = 0; i < oDrain.u32Count; ++i)
                Invoke_On_Exit(pState, oDrain.aEntries[i]);
        }
    }
}

} // namespace animus::lua
