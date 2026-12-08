// SPDX-License-Identifier: MIT
//
// `AnimusLuaHost.exe <script.lua>` - runs one script, then, if it
// registered an animus.on_stop or animus.on_exit callback, keeps the
// process alive and drains events into them via LuaEventLoop until
// killed. If the script registered neither, exits right after running
// it - there'd be nothing for the loop to deliver.
//
// The ordering here (Run_File fully returns before LuaEventLoop::Start
// is ever called) is what makes LuaEventLoop's single-thread-touches-L
// rule hold: this thread never calls back into Lua once the loop starts.
#include "lua_host.hpp"
#include "lua_event_loop.hpp"
#include "lua_bindings.hpp"
#include <cstdio>
#include <chrono>
#include <thread>

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("usage: %s <script.lua>\n", argv[0]);
        return 1;
    }

    animus::lua::LuaHost oHost;
    if (!oHost.Init()) {
        printf("LuaHost::Init failed\n");
        return 1;
    }

    std::string oError;
    if (!oHost.Run_File(argv[1], oError)) {
        printf("script error: %s\n", oError.c_str());
        return 1;
    }

    if (!animus::lua::Has_On_Stop_Callback(oHost.Raw()) &&
        !animus::lua::Has_On_Exit_Callback(oHost.Raw()))
        return 0;

    printf("callback registered - watching for events, Ctrl+C to quit\n");
    animus::lua::LuaEventLoop oLoop;
    oLoop.Start(oHost.Raw());
    for (;;) std::this_thread::sleep_for(std::chrono::hours(1));
}
