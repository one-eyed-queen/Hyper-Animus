// SPDX-License-Identifier: MIT
//
// Transport hub: multiplexes the halted-core debug state machine across
// multiple transport frontends (GDB TCP stub, KD named pipe, future
// transports) without duplicating the break/continue/step/register
// state. Each transport registers a handler; the hub forwards stop
// events to all registered transports and serializes command dispatch
// so two transports can't race on a step/continue.
#pragma once

#include "../shared/types.hpp"
#include <functional>
#include <vector>

namespace animus::transport {

constexpr u32 MAX_TRANSPORTS = 4;

// Stop event pushed from the hub to each registered transport
struct StopEvent {
    u32 u32CoreId;
    u32 u32Reason;    // ANIMUS_STOP_REASON_*
    u64 u64Rip;
};

using StopNotifyFn = std::function<void(const StopEvent& rEvt)>;

class TransportHub {
public:
    // Register a transport's stop-notification callback. Returns a
    // handle (index) for Unregister.
    int Register(StopNotifyFn pfn);
    void Unregister(int iHandle);

    // Called by the debug controller (or the GDB/KD dispatch loops)
    // when a stop event occurs. Fans out to all registered transports.
    void Notify_Stop(const StopEvent& rEvt);

private:
    struct Entry {
        bool         bUsed = false;
        StopNotifyFn pfn;
    };
    Entry m_aEntries[MAX_TRANSPORTS] = {};
};

TransportHub& Hub();

} // namespace animus::transport
