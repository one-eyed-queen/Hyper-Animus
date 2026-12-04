// SPDX-License-Identifier: MIT
#include "named_pipe_server.hpp"

#ifdef _WIN32

namespace animus::transport {

bool NamedPipeServer::Start(const char* pszPipeName, KdHandlerFn pfnHandler) {
    if (m_bRunning) return false;
    m_oPipeName  = std::string("\\\\.\\pipe\\") + pszPipeName;
    m_pfnHandler = std::move(pfnHandler);
    m_bStop      = false;

    m_hPipe = CreateNamedPipeA(
        m_oPipeName.c_str(),
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1,         // one instance
        65536,     // out buffer
        65536,     // in buffer
        0,         // default timeout
        nullptr);  // default security
    if (m_hPipe == INVALID_HANDLE_VALUE) return false;

    m_hThread = CreateThread(nullptr, 0, Thread_Proc, this, 0, nullptr);
    if (!m_hThread) {
        CloseHandle(m_hPipe);
        m_hPipe = INVALID_HANDLE_VALUE;
        return false;
    }
    m_bRunning = true;
    return true;
}

void NamedPipeServer::Stop() {
    m_bStop = true;
    if (m_hPipe != INVALID_HANDLE_VALUE) {
        // Break any blocking ConnectNamedPipe/ReadFile
        CancelIoEx(m_hPipe, nullptr);
        DisconnectNamedPipe(m_hPipe);
        CloseHandle(m_hPipe);
        m_hPipe = INVALID_HANDLE_VALUE;
    }
    if (m_hThread) {
        WaitForSingleObject(m_hThread, 3000);
        CloseHandle(m_hThread);
        m_hThread = nullptr;
    }
    m_bRunning = false;
}

DWORD WINAPI NamedPipeServer::Thread_Proc(LPVOID pCtx) {
    static_cast<NamedPipeServer*>(pCtx)->Run();
    return 0;
}

void NamedPipeServer::Run() {
    u8 aBuf[65536];
    u32 u32PacketId = 0x80800000;

    while (!m_bStop) {
        // Wait for a client to connect
        if (!ConnectNamedPipe(m_hPipe, nullptr)) {
            if (GetLastError() != ERROR_PIPE_CONNECTED) {
                if (m_bStop) break;
                Sleep(100);
                continue;
            }
        }

        // Send initial state-change so WinDbg knows we're stopped
        {
            auto oSc = Kd_Format_State_Change(0, u32PacketId++);
            DWORD dwWritten = 0;
            WriteFile(m_hPipe, oSc.data(), static_cast<DWORD>(oSc.size()),
                      &dwWritten, nullptr);
        }

        // Read-dispatch loop
        while (!m_bStop) {
            DWORD dwRead = 0;
            if (!ReadFile(m_hPipe, aBuf, sizeof(aBuf), &dwRead, nullptr) || dwRead == 0)
                break;

            KdRequest oReq;
            if (!Kd_Decode_Packet(aBuf, dwRead, oReq)) {
                // Could be a control packet (ACK/reset) — just ACK back
                auto oAck = Kd_Format_Ack(u32PacketId);
                DWORD dw = 0;
                WriteFile(m_hPipe, oAck.data(), static_cast<DWORD>(oAck.size()), &dw, nullptr);
                continue;
            }

            // ACK the received packet
            {
                auto oAck = Kd_Format_Ack(oReq.u32Id);
                DWORD dw = 0;
                WriteFile(m_hPipe, oAck.data(), static_cast<DWORD>(oAck.size()), &dw, nullptr);
            }

            // Dispatch to handler
            std::vector<u8> oReplyData;
            const bool bHandled = m_pfnHandler && m_pfnHandler(oReq, oReplyData);

            if (oReq.eAction == KdAction::CONTINUE) {
                // After continue, wait for the next stop event before
                // sending anything — the handler should block until a
                // stop occurs and fill oReplyData with a state-change.
                if (bHandled && !oReplyData.empty()) {
                    DWORD dw = 0;
                    WriteFile(m_hPipe, oReplyData.data(),
                              static_cast<DWORD>(oReplyData.size()), &dw, nullptr);
                }
                continue;
            }

            // Format and send reply
            auto oReply = Kd_Format_Reply(
                oReq.eAction, u32PacketId++,
                oReplyData.data(), static_cast<u32>(oReplyData.size()));
            DWORD dw = 0;
            WriteFile(m_hPipe, oReply.data(), static_cast<DWORD>(oReply.size()), &dw, nullptr);
        }

        DisconnectNamedPipe(m_hPipe);
    }

    m_bRunning = false;
}

} // namespace animus::transport

#else // !_WIN32

namespace animus::transport {

bool NamedPipeServer::Start(const char*, KdHandlerFn) { return false; }
void NamedPipeServer::Stop() {}

} // namespace animus::transport

#endif
