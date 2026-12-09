// SPDX-License-Identifier: MIT
//
// `AnimusTui.exe [path-to-Animus.sys]` - the interactive launcher.
// Probes the environment, loads+starts the driver, then runs the
// policy/plugin/attach command loop (tui_commands.cpp) until 'quit'.
// Needs an elevated prompt - SCM service install/start requires it.
#include "tui_startup.hpp"
#include "tui_render.hpp"
#include "tui_commands.hpp"
#include "tui_dll_inject.hpp"
#include <cstdio>
#include <string>
#include <iostream>

int main(int argc, char** argv) {
    animus::tui::Render_Banner();

    animus::tui::EnvironmentProbe oProbe;
    animus::tui::Probe_Environment(oProbe);
    animus::tui::Render_Environment(oProbe);

    if (!oProbe.bIsElevated) {
        printf("\nnot elevated - driver load will fail. Restart as Administrator.\n");
        return 1;
    }

    // scripts/load.bat's default is relative to the repo, not this
    // exe's install location - no attempt here to guess that path the
    // same way; pass it explicitly if the default doesn't match.
    const char* pszSysPath = argc > 1 ? argv[1] : "Animus.sys";

    printf("\nloading driver from: %s\n", pszSysPath);
    std::string oError;
    if (!animus::tui::Load_And_Start_Driver(pszSysPath, oError)) {
        printf("driver load/start failed: %s\n", oError.c_str());
        return 1;
    }
    printf("driver loaded and started\n\n");

    animus::tui::Render_Help();

    std::string oLine;
    printf("\n> ");
    while (std::getline(std::cin, oLine)) {
        animus::tui::Poll_Auto_Escalate();
        if (!animus::tui::Execute_Command(oLine))
            break;
        printf("\n> ");
    }

    animus::tui::Shutdown_Plugins();
    return 0;
}
