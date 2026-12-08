// SPDX-License-Identifier: MIT
#include "transport_hub.hpp"

namespace animus::transport {

int TransportHub::Register(StopNotifyFn pfn) {
    for (u32 i = 0; i < MAX_TRANSPORTS; ++i) {
        if (!m_aEntries[i].bUsed) {
            m_aEntries[i].bUsed = true;
            m_aEntries[i].pfn = std::move(pfn);
            return static_cast<int>(i);
        }
    }
    return -1;
}

void TransportHub::Unregister(int iHandle) {
    if (iHandle >= 0 && iHandle < static_cast<int>(MAX_TRANSPORTS)) {
        m_aEntries[iHandle].bUsed = false;
        m_aEntries[iHandle].pfn = nullptr;
    }
}

void TransportHub::Notify_Stop(const StopEvent& rEvt) {
    for (u32 i = 0; i < MAX_TRANSPORTS; ++i) {
        if (m_aEntries[i].bUsed && m_aEntries[i].pfn)
            m_aEntries[i].pfn(rEvt);
    }
}

static TransportHub s_oHub;
TransportHub& Hub() { return s_oHub; }

} // namespace animus::transport
