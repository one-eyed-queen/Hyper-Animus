// SPDX-License-Identifier: MIT
//
// Minimal standalone entry point: `AnimusGdbStub.exe [port]`. Loops
// Serve_One so a GDB session that disconnects doesn't kill the process -
// reattach and it's still listening. Not wired into the TUI (Phase 3,
// not built yet) - this is the whole program for now.
#include "gdb_server.hpp"
#include "gdb_dispatch.hpp"
#include <cstdio>
#include <cstdlib>

int main(int argc, char** argv) {
    const unsigned short u16Port =
        static_cast<unsigned short>(argc > 1 ? strtoul(argv[1], nullptr, 10) : 1234);

    printf("animus gdb stub listening on 127.0.0.1:%u\n", u16Port);
    for (;;) {
        animus::gdb::GdbDispatch oDispatch;
        animus::gdb::GdbServer oServer;
        oServer.Serve_One(u16Port,
            [&oDispatch](const std::string& rPayload, uintptr_t uSocket) {
                return oDispatch.Handle(rPayload, uSocket);
            });
        printf("client disconnected, waiting for the next one\n");
    }
}
