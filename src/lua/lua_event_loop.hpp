// SPDX-License-Identifier: MIT
//
// Drains Wait_For_Event on a dedicated thread and calls into Lua via
// lua_bindings.cpp's Invoke_On_Stop. The one thread-safety rule that
// matters: once Start() has been called, nothing else may touch the
// lua_State that was passed to it - see lua_main.cpp for how the
// caller enforces that (run the script to completion first, start the
// loop after, never call back into Lua from the main thread again).
#pragma once

#include "../shared/types.hpp"
#include <thread>
#include <atomic>

struct lua_State;

namespace animus::lua {

class LuaEventLoop {
public:
    ~LuaEventLoop();

    void Start(lua_State* pState);
    void Stop();

private:
    void Run(lua_State* pState);

    std::thread m_oThread;
    std::atomic<bool> m_bRunning{ false };
};

} // namespace animus::lua
