// SPDX-License-Identifier: MIT
#include "codex.hpp"

#include <ntddk.h>
#include <ntstrsafe.h>
#include <intrin.h>

#pragma comment(lib, "ntstrsafe.lib")

namespace animus::codex {

#if DBG
volatile long g_Level = static_cast<long>(Level::TRACE);
#else
volatile long g_Level = static_cast<long>(Level::INFO);
#endif

// Serial mirror callback (see codex.hpp). Installed/removed by the optional
// serial layer at PASSIVE; read by Emit from arbitrary IRQL.
static void (*g_pfnSerialMirror)(const char*, unsigned long) = nullptr;

void Set_Serial_Mirror(void (*pfnMirror)(const char* pszLine, unsigned long ulLen)) {
    g_pfnSerialMirror = pfnMirror;
}

const char* Level_Name(Level eLevel) {
    switch (eLevel) {
    case Level::ERROR: return "ERR ";
    case Level::WARN:  return "WARN";
    case Level::INFO:  return "INFO";
    case Level::DEBUG: return "DBG ";
    case Level::TRACE: return "TRCE";
    default:           return "----";
    }
}

static ULONG Dbg_Level(Level eLevel) {
    switch (eLevel) {
    case Level::ERROR: return DPFLTR_ERROR_LEVEL;
    case Level::WARN:  return DPFLTR_WARNING_LEVEL;
    case Level::TRACE: return DPFLTR_TRACE_LEVEL;
    default:           return DPFLTR_INFO_LEVEL;
    }
}

static const char* Basename(const char* szPath) {
    const char* szBase = szPath;
    for (const char* p = szPath; *p; ++p)
        if (*p == '\\' || *p == '/')
            szBase = p + 1;
    return szBase;
}

void Init() {
    DbgSetDebugFilterState(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,   TRUE);
    DbgSetDebugFilterState(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL, TRUE);
    DbgSetDebugFilterState(DPFLTR_IHVDRIVER_ID, DPFLTR_TRACE_LEVEL,   TRUE);
    DbgSetDebugFilterState(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,    TRUE);
#if DBG
    g_Level = static_cast<long>(Level::TRACE);
#else
    g_Level = static_cast<long>(Level::INFO);
#endif
}

void Set_Level(Level eLevel) {
    long lWant = static_cast<long>(eLevel);
    const long lCeil = static_cast<long>(K_BUILD_MAX);
    if (lWant < static_cast<long>(Level::NONE)) lWant = static_cast<long>(Level::NONE);
    if (lWant > lCeil) lWant = lCeil;
    InterlockedExchange(&g_Level, lWant);
}

void Emit(Level eLevel, const char* szFile, int iLine, const char* szFunc,
          const char* szFmt, ...) {
    char aPrefix[192];
    const ULONG ulCpu = KeGetCurrentProcessorNumberEx(nullptr);
    const KIRQL irql = KeGetCurrentIrql();
    const unsigned long long u64Tsc = __rdtsc();

    RtlStringCchPrintfA(
        aPrefix, ARRAYSIZE(aPrefix),
        "[Animus][%s][cpu=%lu irql=%u tsc=%llu] %s:%d %s(): ",
        Level_Name(eLevel), ulCpu, static_cast<unsigned>(irql), u64Tsc,
        Basename(szFile), iLine, szFunc);

    // Optional serial mirror gets the same text without altering the debugger
    // path below (second formatting pass only while a mirror is registered).
    if (g_pfnSerialMirror != nullptr) {
        char aBody[384];
        va_list vaMirror;
        va_start(vaMirror, szFmt);
        const NTSTATUS eFmt = RtlStringCchVPrintfA(
            aBody, ARRAYSIZE(aBody), szFmt, vaMirror);
        va_end(vaMirror);
        if (NT_SUCCESS(eFmt)) {
            char aLine[512];
            RtlStringCchPrintfA(aLine, ARRAYSIZE(aLine), "%s%s", aPrefix, aBody);
            size_t cbLine = 0;
            if (NT_SUCCESS(RtlStringCchLengthA(aLine, ARRAYSIZE(aLine), &cbLine)))
                g_pfnSerialMirror(aLine, static_cast<unsigned long>(cbLine));
        }
    }

    va_list vaArgs;
    va_start(vaArgs, szFmt);
    vDbgPrintExWithPrefix(aPrefix, DPFLTR_IHVDRIVER_ID, Dbg_Level(eLevel), szFmt, vaArgs);
    va_end(vaArgs);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, Dbg_Level(eLevel), "\n");
}

void Hexdump(Level eLevel, const char* szTag, const void* pData, unsigned long ulLen) {
    const auto* pBytes = static_cast<const unsigned char*>(pData);
    Emit(eLevel, __FILE__, __LINE__, "Hexdump", "%s: %lu bytes @ %p", szTag, ulLen, pData);

    char aLine[80];
    for (unsigned long ulOff = 0; ulOff < ulLen; ulOff += 16) {
        RtlStringCchPrintfA(aLine, ARRAYSIZE(aLine), "  %04lx: ", ulOff);
        for (unsigned long i = 0; i < 16 && (ulOff + i) < ulLen; ++i) {
            char aByte[4];
            RtlStringCchPrintfA(aByte, ARRAYSIZE(aByte), "%02x ", pBytes[ulOff + i]);
            RtlStringCchCatA(aLine, ARRAYSIZE(aLine), aByte);
        }
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, Dbg_Level(eLevel), "%s\n", aLine);
    }
}

ScopeTracer::ScopeTracer(const char* szF, int iL, const char* szFn)
    : szFile(szF), iLine(iL), szFunc(szFn) {
    Emit(Level::TRACE, szFile, iLine, szFunc, "-> enter");
}

ScopeTracer::~ScopeTracer() {
    Emit(Level::TRACE, szFile, iLine, szFunc, "<- leave");
}

} // namespace animus::codex
