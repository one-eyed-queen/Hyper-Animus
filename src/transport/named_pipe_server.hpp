// SPDX-License-Identifier: MIT
//
// Win32 named-pipe server for the WinDbg `com:pipe` protocol. One pipe
// instance, one connected client at a time (WinDbg opens exactly one
// connection). Blocking I/O on a dedicated thread — the GDB stub
// already has its own TCP server thread, and this is the KD-protocol
// equivalent.
#pragma once

#include "../shared/types.hpp"
#include "kd_packet.hpp"
#include <string>
#include <functional>

#ifdef _WIN32
#include <windows.h>
#endif

namespace animus::transport {

// Callback the pipe server invokes for each decoded KD request. The
// callee fills rReply and returns true to send it, or returns false
// to send an error/unsupported reply.
using KdHandlerFn = std::function<bool(const KdRequest& rReq, std::vector<u8>& rReply)>;

class NamedPipeServer {
public:
    // Start the server on \\.\pipe\<name>. Spawns a background thread
    // that blocks on ConnectNamedPipe → Read → dispatch → Write → loop.
    bool Start(const char* pszPipeName, KdHandlerFn pfnHandler);
    void Stop();
    bool Is_Running() const { return m_bRunning; }

private:
#ifdef _WIN32
    HANDLE m_hPipe = INVALID_HANDLE_VALUE;
    HANDLE m_hThread = nullptr;
    static DWORD WINAPI Thread_Proc(LPVOID pCtx);
    void Run();
#endif
    volatile bool m_bRunning = false;
    volatile bool m_bStop = false;
    std::string m_oPipeName;
    KdHandlerFn m_pfnHandler;
};

} // namespace animus::transport
