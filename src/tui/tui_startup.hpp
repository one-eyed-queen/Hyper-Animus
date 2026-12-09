// SPDX-License-Identifier: MIT
//
// Startup sequence: probe what the OS already enforces, load+start the
// Animus service if it isn't already, then IOCTL_START to enter ring -1.
// Loading the service (SCM) and starting the hypervisor (IOCTL_START,
// already in animus_client.hpp) are two different "start"s - the first
// has to succeed before the second is even reachable, since there's no
// device to open until the service is running.
#pragma once

#include "../shared/types.hpp"
#include <string>

namespace animus::tui {

struct EnvironmentProbe {
    bool bIsElevated           = false;
    bool bTestSigningOn        = false;   // CODEINTEGRITY_OPTION_TESTSIGN
    bool bHvciEnabled          = false;   // CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
    bool bCiQuerySucceeded     = false;   // false => the two bits above are unknown, not "off"
    bool bOtherHypervisorPresent = false; // CPUID.1:ECX[31]
};

// Fills rOut with what's determinable locally. Never hard-fails - an
// individual check that errors just leaves its field false (or, for
// the CodeIntegrity bits, bCiQuerySucceeded false so the caller can
// tell "off" from "couldn't ask").
void Probe_Environment(EnvironmentProbe& rOut);

bool Is_Elevated();

// Installs (if needed) and starts the "Animus" kernel service from
// pszSysPath, then issues IOCTL_START. Tolerant of "service already
// exists" / "already running" - this is meant to be safe to call every
// time the TUI starts, not just on a clean machine.
bool Load_And_Start_Driver(const char* pszSysPath, std::string& rError);

} // namespace animus::tui
