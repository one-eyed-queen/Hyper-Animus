// SPDX-License-Identifier: MIT
//
// whpctl: report what the driverless WHP backend makes of this machine.
//
// The smallest useful program for this path. It exists so the whole stack -
// transport resolution, partition create, memory map, register sync - is
// exercised by something that can run on an ordinary machine without loading a
// driver, which is the only way to tell a build that works from one that merely
// links.
#include <cstdio>

#include "whp_result.hpp"

#if defined(_WIN32)
#include "whp_host.hpp"
#include "whp_transport.hpp"
#endif

using namespace animus::whp;

int main() {
    std::printf("Hyper-Animus whpctl (driverless WHP backend)\n");

#if !defined(_WIN32)
    std::printf("  WHP is a Windows-only transport; this build is not for Windows.\n");
    return 0;
#else
    if (!Whp_Available()) {
        std::printf("  WHP not available. Enable the Windows Hypervisor Platform\n"
                    "  feature and ensure Hyper-V/VBS provides the root hypervisor.\n");
        return 1;
    }
    std::printf("  WHP available: yes\n");

    WhpHost oHost;
    Result eResult = oHost.Create(2ull * 1024 * 1024);  // 2 MiB guest RAM
    if (Failed(eResult)) {
        std::printf("  partition bring-up failed: %s\n", Result_Name(eResult));
        return 1;
    }
    std::printf("  partition: 1 vcpu, %llu bytes guest RAM at gpa 0\n",
                static_cast<unsigned long long>(oHost.Guest_Size()));

    // A HLT at the reset vector: write it in, run one step, and name the exit.
    // Proves run + register sync end to end on this host.
    oHost.Guest_Base()[0] = 0xF4;  // HLT
    oHost.Vcpu().u64Rip = 0;
    if (Failed(oHost.Sync_Out())) {
        std::printf("  register sync-out failed\n");
        return 1;
    }
    eResult = oHost.Run_Once();
    if (Failed(eResult)) {
        std::printf("  run failed: %s\n", Result_Name(eResult));
        return 1;
    }
    std::printf("  first exit: %s\n",
                Whp_Exit_Reason_Name(oHost.Last_Exit().oContext.ExitReason));
    return 0;
#endif
}
