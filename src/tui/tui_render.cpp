// SPDX-License-Identifier: MIT
#include "tui_render.hpp"
#include "tui_policy.hpp"
#include <cstdio>
#include <vector>

namespace animus::tui {

void Render_Banner() {
    printf("================================\n");
    printf(" Animus TUI\n");
    printf("================================\n");
}

void Render_Environment(const EnvironmentProbe& rProbe) {
    printf("elevated:            %s\n", rProbe.bIsElevated ? "yes" : "no");
    printf("other hypervisor:    %s\n", rProbe.bOtherHypervisorPresent ? "present" : "none detected");
    if (rProbe.bCiQuerySucceeded) {
        printf("test signing:        %s\n", rProbe.bTestSigningOn ? "on" : "off");
        printf("HVCI:                %s\n", rProbe.bHvciEnabled ? "enabled" : "disabled");
    } else {
        printf("test signing / HVCI: unknown (code integrity query failed)\n");
    }
}

void Render_Policy_Table() {
    std::vector<PolicyEntry> oEntries;
    Policy_Table().List(oEntries);
    if (oEntries.empty()) {
        printf("(no processes under policy)\n");
        return;
    }
    printf("%-10s %-10s %-s\n", "pid", "level", "name");
    for (const PolicyEntry& rEntry : oEntries) {
        printf("%-10llu %-10s %-s\n",
               static_cast<unsigned long long>(rEntry.u64Pid),
               Policy_Level_Name(rEntry.eLevel),
               rEntry.oName.c_str());
    }
}

void Render_Help() {
    printf(
        "commands:\n"
        "  status                        environment probe + policy table\n"
        "  policy add <pid> <level> [name]   level: passthrough|monitor|guard|full\n"
        "  policy remove <pid>\n"
        "  policy list\n"
        "  attach <pid> [name]           shorthand for 'policy add <pid> full [name]'\n"
        "  plugin load <path.lua>\n"
        "  plugin unload <path.lua>\n"
        "  plugin list\n"
        "  help\n"
        "  quit\n"
        "For memory/register/breakpoint/hook/cpuid/msr access, use AnimusCli.exe -\n"
        "that command set isn't duplicated here, see docs/roadmap.md.\n");
}

} // namespace animus::tui
