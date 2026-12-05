// SPDX-License-Identifier: MIT
//
// GDB remote serial protocol (RSP) transport: one TCP client at a time,
// packet framing ($...#cc, +/- acks). Protocol-agnostic - hands decoded
// payload strings to a dispatcher callback and sends back whatever
// string comes back. Command meaning lives in gdb_dispatch.hpp, not here.
//
// Ctrl-C (\x03) is GDB's async "break while the target runs" signal, sent
// outside normal $...# framing. This server is single-threaded: while a
// packet handler is inside a long wait (e.g. 'c' blocked on
// Wait_For_Event), it isn't back in the recv loop to see that byte
// arrive. So Poll_Ctrl_C is exposed standalone, not folded into the
// framing loop - gdb_dispatch's own 'c' handling polls it between short
// Wait_For_Event timeouts instead of one unbounded blocking call. There
// is still no true async interrupt here (no second reader thread); a
// Ctrl-C can only be noticed on one of those poll ticks.
//
// User-mode only (Winsock2). Link ws2_32.lib.
#pragma once

#include "../shared/types.hpp"
#include <cstdint>
#include <functional>
#include <string>

namespace animus::gdb {

// Called once per decoded RSP packet payload (the bytes between $ and #,
// already checksum-verified), with the live client socket so a handler
// that needs to block (see Poll_Ctrl_C above) can poll it. Return the
// reply payload (no $/#/checksum - the server adds framing).
using PacketHandler = std::function<std::string(const std::string& rPayload, uintptr_t uSocket)>;

// Non-blocking: true and consumes the byte if a pending \x03 is sitting
// in the socket's receive buffer, false otherwise (including on error -
// treated as "no Ctrl-C", not fatal, since this is only ever a poll).
bool Poll_Ctrl_C(uintptr_t uSocket);

class GdbServer {
public:
    // Binds u16Port on 127.0.0.1 and blocks accepting + serving exactly
    // one client connection. Returns when that client disconnects. Call
    // again (or loop this call) to accept the next one - there is no
    // concurrent multi-client support, matching GDB's own one-session-
    // per-remote-target model.
    bool Serve_One(u16 u16Port, const PacketHandler& rOnPacket);

private:
    bool Read_Packet(uintptr_t uSocket, std::string& rOut);
    bool Send_Packet(uintptr_t uSocket, const std::string& rPayload);
};

} // namespace animus::gdb
