// SPDX-License-Identifier: MIT
#include "win_proc.hpp"

#if defined(_WIN32)

#include <windows.h>
#include <cstdio>

namespace animus::whp {

bool Win_Get_Proc(const char* pszName, void** ppOut) {
    if (pszName == nullptr || ppOut == nullptr) {
        return false;
    }
    *ppOut = nullptr;

    // KernelBase.dll holds the WHP surface on current Windows; fall back to
    // ntdll for the handful of entry points that still live there. Both are
    // already mapped into every process, so GetModuleHandleA won't load code.
    static const char* const apszModules[] = { "KernelBase.dll", "ntdll.dll" };

    for (const char* pszModule : apszModules) {
        HMODULE hModule = GetModuleHandleA(pszModule);
        if (hModule == nullptr) {
            continue;
        }
        FARPROC pProc = GetProcAddress(hModule, pszName);
        if (pProc != nullptr) {
            *ppOut = reinterpret_cast<void*>(pProc);
            return true;
        }
    }

    // whvmapi.dll is the import library home for WHP; try it last so a host that
    // keeps the entry points only there still resolves, without a static import.
    HMODULE hWhv = GetModuleHandleA("WinHvPlatform.dll");
    if (hWhv == nullptr) {
        hWhv = LoadLibraryA("WinHvPlatform.dll");
    }
    if (hWhv != nullptr) {
        FARPROC pProc = GetProcAddress(hWhv, pszName);
        if (pProc != nullptr) {
            *ppOut = reinterpret_cast<void*>(pProc);
            return true;
        }
    }

    return false;
}

const char* Win_Last_Error() {
    static thread_local char acBuf[256];
    const DWORD dwErr = GetLastError();
    const DWORD dwLen = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, dwErr, 0, acBuf, sizeof(acBuf) - 1, nullptr);
    if (dwLen == 0) {
        std::snprintf(acBuf, sizeof(acBuf), "error 0x%08lx", dwErr);
    }
    return acBuf;
}

} // namespace animus::whp

#endif // _WIN32
