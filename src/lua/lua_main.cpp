// SPDX-License-Identifier: MIT
//
// `AnimusLuaHost.exe <script.lua>` - runs one script against the
// animus.* bindings and exits. Not the long-running plugin host the
// roadmap describes (that wants the event-loop thread mentioned in
// lua_bindings.hpp) - this is enough to actually exercise lua_host.cpp
// against a real script.
#include "lua_host.hpp"
#include <cstdio>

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
    return 0;
}
