// SPDX-License-Identifier: MIT
#include "tui_policy.hpp"
#include "../dll/animus_client.hpp"
#include <algorithm>
#include <cstring>

namespace animus::tui {

const char* Policy_Level_Name(PolicyLevel eLevel) {
    switch (eLevel) {
    case PolicyLevel::PASSTHROUGH: return "passthrough";
    case PolicyLevel::MONITOR:     return "monitor";
    case PolicyLevel::GUARD:       return "guard";
    case PolicyLevel::FULL:        return "full";
    default:                       return "?";
    }
}

bool Policy_Level_From_Text(const char* pszText, PolicyLevel& rOutLevel) {
    if (!strcmp(pszText, "passthrough")) { rOutLevel = PolicyLevel::PASSTHROUGH; return true; }
    if (!strcmp(pszText, "monitor"))     { rOutLevel = PolicyLevel::MONITOR;     return true; }
    if (!strcmp(pszText, "guard"))       { rOutLevel = PolicyLevel::GUARD;       return true; }
    if (!strcmp(pszText, "full"))        { rOutLevel = PolicyLevel::FULL;        return true; }
    return false;
}

static PolicyTable g_oPolicyTable;
PolicyTable& Policy_Table() { return g_oPolicyTable; }

void PolicyTable::Refresh_Exit_Trace_Scope() const {
    const bool bAnyActive = std::any_of(m_oEntries.begin(), m_oEntries.end(),
        [](const PolicyEntry& rEntry) { return rEntry.eLevel != PolicyLevel::PASSTHROUGH; });

    AnimusExitTraceSetIn oIn = {};
    oIn.u32Enabled = bAnyActive ? 1u : 0u;
    oIn.u64TargetPid = ~0ull;   // "registry" - every Track_Process'd pid, see exit_trace.cpp
    client::Set_Exit_Trace(oIn);
}

bool PolicyTable::Add(u64 u64Pid, const std::string& rName, PolicyLevel eLevel) {
    auto it = std::find_if(m_oEntries.begin(), m_oEntries.end(),
        [u64Pid](const PolicyEntry& rEntry) { return rEntry.u64Pid == u64Pid; });

    const bool bWasTracked = it != m_oEntries.end() && it->eLevel != PolicyLevel::PASSTHROUGH;
    const bool bNowTracked = eLevel != PolicyLevel::PASSTHROUGH;

    if (it != m_oEntries.end()) {
        it->oName = rName;
        it->eLevel = eLevel;
    } else {
        if (m_oEntries.size() >= MAX_ENTRIES)
            return false;
        m_oEntries.push_back({ u64Pid, rName, eLevel });
    }

    if (bNowTracked && !bWasTracked)
        client::Track_Process(u64Pid);
    else if (!bNowTracked && bWasTracked)
        client::Untrack_Process(u64Pid);

    Refresh_Exit_Trace_Scope();
    return true;
}

bool PolicyTable::Remove(u64 u64Pid) {
    auto it = std::find_if(m_oEntries.begin(), m_oEntries.end(),
        [u64Pid](const PolicyEntry& rEntry) { return rEntry.u64Pid == u64Pid; });
    if (it == m_oEntries.end())
        return false;

    if (it->eLevel != PolicyLevel::PASSTHROUGH)
        client::Untrack_Process(u64Pid);
    m_oEntries.erase(it);

    Refresh_Exit_Trace_Scope();
    return true;
}

void PolicyTable::List(std::vector<PolicyEntry>& rOut) const {
    rOut = m_oEntries;
}

bool PolicyTable::Find(u64 u64Pid, PolicyEntry& rOut) const {
    auto it = std::find_if(m_oEntries.begin(), m_oEntries.end(),
        [u64Pid](const PolicyEntry& rEntry) { return rEntry.u64Pid == u64Pid; });
    if (it == m_oEntries.end())
        return false;
    rOut = *it;
    return true;
}

} // namespace animus::tui
