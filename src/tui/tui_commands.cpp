// SPDX-License-Identifier: MIT
#include "tui_commands.hpp"
#include "tui_policy.hpp"
#include "tui_startup.hpp"
#include "tui_render.hpp"
#include "../lua/lua_host.hpp"
#include "../lua/lua_event_loop.hpp"
#include "../lua/lua_bindings.hpp"
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <vector>
#include <map>
#include <memory>

namespace animus::tui {

namespace {

struct LoadedPlugin {
    lua::LuaHost      oHost;
    lua::LuaEventLoop oLoop;
};

// Keyed by script path. unique_ptr so the map never copies a
// LoadedPlugin - LuaHost's lua_State ownership isn't copy-safe (see
// lua_host.hpp), and node-based std::map wouldn't need to copy existing
// entries on insert anyway, but unique_ptr makes that guarantee explicit
// instead of relying on knowing std::map's internals.
std::map<std::string, std::unique_ptr<LoadedPlugin>> g_oPlugins;

std::vector<std::string> Split(const std::string& rLine) {
    std::vector<std::string> oTokens;
    std::istringstream oStream(rLine);
    std::string oToken;
    while (oStream >> oToken)
        oTokens.push_back(oToken);
    return oTokens;
}

void Cmd_Status() {
    EnvironmentProbe oProbe;
    Probe_Environment(oProbe);
    Render_Environment(oProbe);
    printf("\n");
    Render_Policy_Table();
}

void Cmd_Policy(const std::vector<std::string>& rArgs) {
    if (rArgs.size() < 2) {
        printf("usage: policy add|remove|list ...\n");
        return;
    }
    const std::string& rSub = rArgs[1];

    if (rSub == "list") {
        Render_Policy_Table();
        return;
    }
    if (rSub == "remove") {
        if (rArgs.size() < 3) { printf("usage: policy remove <pid>\n"); return; }
        const u64 u64Pid = strtoull(rArgs[2].c_str(), nullptr, 0);
        printf(Policy_Table().Remove(u64Pid) ? "removed\n" : "no such pid under policy\n");
        return;
    }
    if (rSub == "add") {
        if (rArgs.size() < 4) { printf("usage: policy add <pid> <level> [name]\n"); return; }
        const u64 u64Pid = strtoull(rArgs[2].c_str(), nullptr, 0);
        PolicyLevel eLevel;
        if (!Policy_Level_From_Text(rArgs[3].c_str(), eLevel)) {
            printf("unknown level '%s' - expected passthrough|monitor|guard|full\n",
                   rArgs[3].c_str());
            return;
        }
        const std::string oName = rArgs.size() >= 5 ? rArgs[4] : std::string();
        printf(Policy_Table().Add(u64Pid, oName, eLevel) ? "ok\n" : "policy table full\n");
        return;
    }
    printf("unknown 'policy' subcommand '%s'\n", rSub.c_str());
}

void Cmd_Attach(const std::vector<std::string>& rArgs) {
    if (rArgs.size() < 2) { printf("usage: attach <pid> [name]\n"); return; }
    const u64 u64Pid = strtoull(rArgs[1].c_str(), nullptr, 0);
    const std::string oName = rArgs.size() >= 3 ? rArgs[2] : std::string();
    printf(Policy_Table().Add(u64Pid, oName, PolicyLevel::FULL) ? "ok\n" : "policy table full\n");
}

void Cmd_Plugin(const std::vector<std::string>& rArgs) {
    if (rArgs.size() < 2) {
        printf("usage: plugin load|unload|list ...\n");
        return;
    }
    const std::string& rSub = rArgs[1];

    if (rSub == "list") {
        if (g_oPlugins.empty()) { printf("(no plugins loaded)\n"); return; }
        for (const auto& rPair : g_oPlugins)
            printf("  %s\n", rPair.first.c_str());
        return;
    }
    if (rSub == "unload") {
        if (rArgs.size() < 3) { printf("usage: plugin unload <path.lua>\n"); return; }
        auto it = g_oPlugins.find(rArgs[2]);
        if (it == g_oPlugins.end()) { printf("not loaded: %s\n", rArgs[2].c_str()); return; }
        it->second->oLoop.Stop();
        it->second->oHost.Destroy();
        g_oPlugins.erase(it);
        printf("unloaded\n");
        return;
    }
    if (rSub == "load") {
        if (rArgs.size() < 3) { printf("usage: plugin load <path.lua>\n"); return; }
        const std::string& rPath = rArgs[2];
        if (g_oPlugins.count(rPath)) { printf("already loaded: %s\n", rPath.c_str()); return; }

        auto pPlugin = std::make_unique<LoadedPlugin>();
        if (!pPlugin->oHost.Init()) { printf("LuaHost::Init failed\n"); return; }

        std::string oError;
        if (!pPlugin->oHost.Run_File(rPath.c_str(), oError)) {
            printf("script error: %s\n", oError.c_str());
            pPlugin->oHost.Destroy();
            return;
        }

        lua_State* pState = pPlugin->oHost.Raw();
        if (lua::Has_On_Stop_Callback(pState) || lua::Has_On_Exit_Callback(pState))
            pPlugin->oLoop.Start(pState);

        g_oPlugins[rPath] = std::move(pPlugin);
        printf("loaded: %s\n", rPath.c_str());
        return;
    }
    printf("unknown 'plugin' subcommand '%s'\n", rSub.c_str());
}

} // namespace

bool Execute_Command(const std::string& rLine) {
    const std::vector<std::string> oArgs = Split(rLine);
    if (oArgs.empty())
        return true;

    const std::string& rCmd = oArgs[0];
    if (rCmd == "quit" || rCmd == "exit") return false;
    if (rCmd == "help")                   Render_Help();
    else if (rCmd == "status")            Cmd_Status();
    else if (rCmd == "policy")            Cmd_Policy(oArgs);
    else if (rCmd == "attach")            Cmd_Attach(oArgs);
    else if (rCmd == "plugin")            Cmd_Plugin(oArgs);
    else printf("unknown command '%s' - try 'help'\n", rCmd.c_str());
    return true;
}

void Shutdown_Plugins() {
    for (auto& rPair : g_oPlugins) {
        rPair.second->oLoop.Stop();
        rPair.second->oHost.Destroy();
    }
    g_oPlugins.clear();
}

} // namespace animus::tui
