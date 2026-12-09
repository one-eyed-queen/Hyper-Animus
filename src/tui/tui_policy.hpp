// SPDX-License-Identifier: MIT
//
// Process-selective policy table. Four levels per the roadmap, but be
// clear about what each one actually does today: PASSTHROUGH tracks
// nothing (zero driver-side overhead, the whole point of the level).
// MONITOR/GUARD/FULL all currently do the same real thing - Track_Process
// so the driver can resolve the pid's CR3, and exit tracing scoped to
// the tracked-process registry (Set_Exit_Trace with the existing ~0
// "registry" target, see core/trace/exit_trace.cpp's In_Scope). The
// distinction between GUARD's W^X/IDT-guard and FULL's KVA-shadow/CI
// enforcement is Phase 4 - not built, so not faked here. The level is
// still recorded and reported; it just doesn't change driver behavior
// beyond MONITOR's until that lands.
#pragma once

#include "../shared/types.hpp"
#include <string>
#include <vector>

namespace animus::tui {

enum class PolicyLevel {
    PASSTHROUGH = 0,
    MONITOR     = 1,
    GUARD       = 2,
    FULL        = 3,
};

const char* Policy_Level_Name(PolicyLevel eLevel);
bool Policy_Level_From_Text(const char* pszText, PolicyLevel& rOutLevel);

struct PolicyEntry {
    u64 u64Pid;
    std::string oName;   // operator-supplied label, not resolved from the pid
    PolicyLevel eLevel;
};

class PolicyTable {
public:
    static constexpr u32 MAX_ENTRIES = 256;   // matches the Phase 4 plan's number

    // Adds/updates rName+eLevel for u64Pid. PASSTHROUGH untracks it if
    // it was tracked under a previous call; anything else tracks it.
    // Either way, refreshes the driver's exit-trace scope to match
    // "any non-passthrough entry exists."
    bool Add(u64 u64Pid, const std::string& rName, PolicyLevel eLevel);
    bool Remove(u64 u64Pid);
    void List(std::vector<PolicyEntry>& rOut) const;
    bool Find(u64 u64Pid, PolicyEntry& rOut) const;

private:
    void Refresh_Exit_Trace_Scope() const;

    std::vector<PolicyEntry> m_oEntries;
};

PolicyTable& Policy_Table();

} // namespace animus::tui
