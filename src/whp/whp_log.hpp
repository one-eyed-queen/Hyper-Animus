// SPDX-License-Identifier: MIT
//
// Minimal user-mode logging for the WHP backend.
//
// The driver proper logs through codex (platform/codex), which is kernel-only.
// The WHP backend runs in Ring 3, so it logs the ordinary way: stderr, and the
// debugger via OutputDebugStringA when one is attached. Kept tiny on purpose -
// this is a transport and an emulator, not a place that needs a logging
// framework.
#pragma once

#include <cstdio>
#include <cstdarg>

#if defined(_WIN32)
#  include <windows.h>
#endif

namespace animus::whp {

inline void Log_Line(char cLevel, const char* pszTag, const char* pszFmt, ...) {
    char acBuf[512];
    int iHead = std::snprintf(acBuf, sizeof(acBuf), "[whp][%c][%s] ", cLevel, pszTag);
    if (iHead < 0) return;

    va_list oArgs;
    va_start(oArgs, pszFmt);
    std::vsnprintf(acBuf + iHead, sizeof(acBuf) - static_cast<unsigned>(iHead), pszFmt, oArgs);
    va_end(oArgs);

    std::fprintf(stderr, "%s\n", acBuf);
#if defined(_WIN32)
    OutputDebugStringA(acBuf);
    OutputDebugStringA("\n");
#endif
}

} // namespace animus::whp

#define WHP_LOGI(tag, ...) ::animus::whp::Log_Line('I', tag, __VA_ARGS__)
#define WHP_LOGW(tag, ...) ::animus::whp::Log_Line('W', tag, __VA_ARGS__)
#define WHP_LOGE(tag, ...) ::animus::whp::Log_Line('E', tag, __VA_ARGS__)
