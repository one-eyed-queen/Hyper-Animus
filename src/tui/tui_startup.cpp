// SPDX-License-Identifier: MIT
#include "tui_startup.hpp"
#include "../dll/animus_client.hpp"
#include <windows.h>
#include <intrin.h>
#include <cstdio>

#pragma comment(lib, "advapi32.lib")   // SCM + token APIs below

namespace animus::tui {

namespace {

// NtQuerySystemInformation's public winternl.h prototype exists, but the
// SYSTEM_INFORMATION_CLASS enum there doesn't list SystemCodeIntegrityInformation
// (it's above the documented range) - resolved by name from ntdll.dll
// instead of declaring our own enum value that might not match whatever
// this SDK's headers actually ship.
using PFN_NtQuerySystemInformation = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

// Not independently verified against a real SDK header in this
// environment (no WDK here) - commonly cited as 103 in NT internals
// references. A wrong value makes the call return a non-zero NTSTATUS,
// which Probe_Environment already treats as "unknown," not a crash.
constexpr ULONG SYSTEM_CODE_INTEGRITY_INFORMATION_CLASS = 103;

struct SystemCodeIntegrityInformation {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

constexpr ULONG CODEINTEGRITY_OPTION_TESTSIGN         = 0x02;
constexpr ULONG CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED = 0x400;

bool Query_Code_Integrity(ULONG& rOutOptions) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return false;

    auto pfnQuery = reinterpret_cast<PFN_NtQuerySystemInformation>(
        GetProcAddress(hNtdll, "NtQuerySystemInformation"));
    if (!pfnQuery) return false;

    SystemCodeIntegrityInformation oInfo = { sizeof(SystemCodeIntegrityInformation), 0 };
    ULONG ulReturned = 0;
    const LONG lStatus = pfnQuery(SYSTEM_CODE_INTEGRITY_INFORMATION_CLASS,
                                   &oInfo, sizeof(oInfo), &ulReturned);
    if (lStatus != 0 /*STATUS_SUCCESS*/) return false;

    rOutOptions = oInfo.CodeIntegrityOptions;
    return true;
}

bool Hypervisor_Present_Bit() {
    int aCpuInfo[4] = {};
    __cpuid(aCpuInfo, 1);
    return (aCpuInfo[2] & (1 << 31)) != 0;   // ECX bit 31
}

} // namespace

bool Is_Elevated() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return false;

    TOKEN_ELEVATION oElevation = {};
    DWORD dwReturned = 0;
    const bool bOk = GetTokenInformation(hToken, TokenElevation, &oElevation,
                                         sizeof(oElevation), &dwReturned) != 0;
    CloseHandle(hToken);
    return bOk && oElevation.TokenIsElevated != 0;
}

void Probe_Environment(EnvironmentProbe& rOut) {
    rOut = {};
    rOut.bIsElevated = Is_Elevated();
    rOut.bOtherHypervisorPresent = Hypervisor_Present_Bit();

    ULONG ulOptions = 0;
    if (Query_Code_Integrity(ulOptions)) {
        rOut.bCiQuerySucceeded = true;
        rOut.bTestSigningOn = (ulOptions & CODEINTEGRITY_OPTION_TESTSIGN) != 0;
        rOut.bHvciEnabled   = (ulOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0;
    }
}

bool Load_And_Start_Driver(const char* pszSysPath, std::string& rError) {
    SC_HANDLE hScm = OpenSCManagerA(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!hScm) {
        rError = "OpenSCManager failed - not elevated?";
        return false;
    }

    SC_HANDLE hService = CreateServiceA(
        hScm, "Animus", "Animus", SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, pszSysPath,
        nullptr, nullptr, nullptr, nullptr, nullptr);

    if (!hService) {
        if (GetLastError() != ERROR_SERVICE_EXISTS) {
            rError = "CreateService failed";
            CloseServiceHandle(hScm);
            return false;
        }
        hService = OpenServiceA(hScm, "Animus", SERVICE_ALL_ACCESS);
        if (!hService) {
            rError = "OpenService failed on an existing Animus service";
            CloseServiceHandle(hScm);
            return false;
        }
    }

    const bool bStarted = StartServiceA(hService, 0, nullptr) != 0;
    const DWORD dwStartErr = GetLastError();
    CloseServiceHandle(hService);
    CloseServiceHandle(hScm);

    if (!bStarted && dwStartErr != ERROR_SERVICE_ALREADY_RUNNING) {
        char acBuf[96];
        snprintf(acBuf, sizeof(acBuf), "StartService failed, GetLastError=%lu", dwStartErr);
        rError = acBuf;
        return false;
    }

    AnimusStartOut oStartOut = {};
    const client::Result eResult = client::Start(oStartOut);
    if (eResult != client::Result::OK) {
        char acBuf[64];
        snprintf(acBuf, sizeof(acBuf), "IOCTL_START failed, ntstatus=0x%x",
                 oStartOut.u32NtStatus);
        rError = acBuf;
        return false;
    }
    return true;
}

} // namespace animus::tui
