// SPDX-License-Identifier: MIT
#include "tui_dll_inject.hpp"
#include "tui_policy.hpp"
#include "../dll/animus_client.hpp"
#include <cstdio>

namespace animus::tui {

void Poll_Auto_Escalate() {
    AnimusProcessEventDrainOut oOut = {};
    if (client::Drain_Process_Events(oOut) != client::Result::OK)
        return;

    for (u32 i = 0; i < oOut.u32Count; ++i) {
        const AnimusProcessEventOut& rEvent = oOut.aEntries[i];
        if (rEvent.u32Type != ANIMUS_PROC_EVENT_IMAGE_LOAD || !rEvent.bIsAnimusDll)
            continue;

        PolicyEntry oEntry;
        if (!Policy_Table().Find(rEvent.u64Pid, oEntry) || oEntry.eLevel == PolicyLevel::FULL)
            continue;   // not a tracked policy, or already at FULL

        printf("[tui] pid %llu loaded Animus.dll - auto-escalating to FULL\n",
               static_cast<unsigned long long>(rEvent.u64Pid));
        Policy_Table().Add(rEvent.u64Pid, oEntry.oName, PolicyLevel::FULL);
    }
}

} // namespace animus::tui
