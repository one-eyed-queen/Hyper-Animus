// SPDX-License-Identifier: MIT
#include "gdb_server.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>

namespace animus::gdb {

namespace {

u8 Hex_Nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<u8>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<u8>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<u8>(c - 'A' + 10);
    return 0;
}

std::string Hex_Byte(u8 b) {
    static const char aHex[] = "0123456789abcdef";
    char buf[2] = { aHex[b >> 4], aHex[b & 0xF] };
    return std::string(buf, 2);
}

bool Recv_Byte(uintptr_t uSocket, char& rOut) {
    const int n = recv(static_cast<SOCKET>(uSocket), &rOut, 1, 0);
    return n == 1;
}

} // namespace

bool Poll_Ctrl_C(uintptr_t uSocket) {
    char c = 0;
    // MSG_PEEK doesn't consume - a non-blocking FIONBIO-style peek via
    // select() first, so a client with nothing pending doesn't stall us.
    u_long uNonBlocking = 1;
    ioctlsocket(static_cast<SOCKET>(uSocket), FIONBIO, &uNonBlocking);
    const int n = recv(static_cast<SOCKET>(uSocket), &c, 1, MSG_PEEK);
    u_long uBlocking = 0;
    ioctlsocket(static_cast<SOCKET>(uSocket), FIONBIO, &uBlocking);
    if (n != 1 || c != '\x03')
        return false;
    // Actually consume it now that we know it's there.
    recv(static_cast<SOCKET>(uSocket), &c, 1, 0);
    return true;
}

bool GdbServer::Read_Packet(uintptr_t uSocket, std::string& rOut) {
    rOut.clear();
    char c = 0;

    // Skip anything before '$' - GDB sometimes sends a stray ack/nak or
    // (outside this function's concern) a Ctrl-C byte we don't expect
    // here since the dispatcher polls for those between commands, not
    // mid-packet.
    for (;;) {
        if (!Recv_Byte(uSocket, c)) return false;
        if (c == '$') break;
    }

    std::string oPayload;
    for (;;) {
        if (!Recv_Byte(uSocket, c)) return false;
        if (c == '#') break;
        oPayload.push_back(c);
    }

    char aCksum[2];
    if (!Recv_Byte(uSocket, aCksum[0])) return false;
    if (!Recv_Byte(uSocket, aCksum[1])) return false;
    const u8 u8Want = static_cast<u8>((Hex_Nibble(aCksum[0]) << 4) | Hex_Nibble(aCksum[1]));

    u8 u8Got = 0;
    for (char ch : oPayload) u8Got = static_cast<u8>(u8Got + static_cast<u8>(ch));

    const char cAck = (u8Got == u8Want) ? '+' : '-';
    send(static_cast<SOCKET>(uSocket), &cAck, 1, 0);
    if (cAck == '-') return Read_Packet(uSocket, rOut);  // GDB will resend

    rOut = oPayload;
    return true;
}

bool GdbServer::Send_Packet(uintptr_t uSocket, const std::string& rPayload) {
    u8 u8Sum = 0;
    for (char ch : rPayload) u8Sum = static_cast<u8>(u8Sum + static_cast<u8>(ch));

    std::string oFramed = "$" + rPayload + "#" + Hex_Byte(u8Sum);

    // GDB acks with +/-; retry once on a nak, same as Read_Packet's
    // resend contract. Not looped indefinitely - a wedged link should
    // surface as a dropped connection, not a silent infinite retry.
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (send(static_cast<SOCKET>(uSocket), oFramed.data(),
                 static_cast<int>(oFramed.size()), 0) <= 0)
            return false;
        char cAck = 0;
        if (!Recv_Byte(uSocket, cAck)) return false;
        if (cAck == '+') return true;
    }
    return false;
}

bool GdbServer::Serve_One(u16 u16Port, const PacketHandler& rOnPacket) {
    WSADATA oWsaData;
    if (WSAStartup(MAKEWORD(2, 2), &oWsaData) != 0)
        return false;

    SOCKET hListen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (hListen == INVALID_SOCKET) { WSACleanup(); return false; }

    sockaddr_in oAddr = {};
    oAddr.sin_family = AF_INET;
    oAddr.sin_addr.s_addr = inet_addr("127.0.0.1");
    oAddr.sin_port = htons(u16Port);

    const int iReuse = 1;
    setsockopt(hListen, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&iReuse), sizeof(iReuse));

    if (bind(hListen, reinterpret_cast<sockaddr*>(&oAddr), sizeof(oAddr)) != 0 ||
        listen(hListen, 1) != 0) {
        closesocket(hListen);
        WSACleanup();
        return false;
    }

    SOCKET hClient = accept(hListen, nullptr, nullptr);
    closesocket(hListen);
    if (hClient == INVALID_SOCKET) { WSACleanup(); return false; }

    for (;;) {
        std::string oPayload;
        if (!Read_Packet(static_cast<uintptr_t>(hClient), oPayload))
            break;
        const std::string oReply = rOnPacket(oPayload, static_cast<uintptr_t>(hClient));
        if (!Send_Packet(static_cast<uintptr_t>(hClient), oReply))
            break;
    }

    closesocket(hClient);
    WSACleanup();
    return true;
}

} // namespace animus::gdb
