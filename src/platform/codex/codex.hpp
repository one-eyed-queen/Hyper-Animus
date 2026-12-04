// SPDX-License-Identifier: MIT
//
// logging API + macros. every record carries level, CPU, IRQL, TSC,
// file:line, function; Debug build is verbose to TRACE, Release compiles
// DEBUG/TRACE out to zero cost.
//
// Usage: ANIMUS_ERR/WARN/INFO/DEBUG/TRACE(fmt, ...), ANIMUS_TRACE_FN(),
//        ANIMUS_HEXDUMP(level, "tag", p, len), ANIMUS_CHECK(status, "what").
#pragma once

#include "codex_level.hpp"
#include "../../shared/status.hpp"
#include <stdarg.h>

namespace animus::codex {

extern volatile long g_Level;  // runtime dial (interlocked)

void Init();
void Set_Level(Level eLevel);
void Emit(Level eLevel, const char* szFile, int iLine, const char* szFunc,
          const char* szFmt, ...);
void Hexdump(Level eLevel, const char* szTag, const void* pData, unsigned long ulLen);
const char* Level_Name(Level eLevel);

// Optional serial mirror: when set, every emitted record is also handed to
// this callback (already formatted, without level filtering applied twice).
// The serial module registers its thunk while its layer is enabled; passing
// nullptr disables mirroring. Assignment happens at PASSIVE (IOCTL) and the
// callback is read from arbitrary IRQL, so keep the registered function
// side-effect-free and IRQL-safe.
void Set_Serial_Mirror(void (*pfnMirror)(const char* pszLine, unsigned long ulLen));

// RAII function tracer (Debug build only).
struct ScopeTracer {
    const char* szFile;
    int iLine;
    const char* szFunc;
    ScopeTracer(const char* szF, int iL, const char* szFn);
    ~ScopeTracer();
};

} // namespace animus::codex

#define ANIMUS_EMIT(eLvl, ...)                                                     \
    do {                                                                       \
        if ((eLvl) <= ::animus::codex::K_BUILD_MAX &&                               \
            (long)(eLvl) <= ::animus::codex::g_Level) {                             \
            ::animus::codex::Emit((eLvl), __FILE__, __LINE__, __FUNCTION__,         \
                             __VA_ARGS__);                                     \
        }                                                                      \
    } while (0)

#define ANIMUS_ERR(...)   ANIMUS_EMIT(::animus::codex::Level::ERROR, __VA_ARGS__)
#define ANIMUS_WARN(...)  ANIMUS_EMIT(::animus::codex::Level::WARN,  __VA_ARGS__)
#define ANIMUS_INFO(...)  ANIMUS_EMIT(::animus::codex::Level::INFO,  __VA_ARGS__)
#define ANIMUS_DEBUG(...) ANIMUS_EMIT(::animus::codex::Level::DEBUG, __VA_ARGS__)
#define ANIMUS_TRACE(...) ANIMUS_EMIT(::animus::codex::Level::TRACE, __VA_ARGS__)
#define ANIMUS_LOG(...)   ANIMUS_INFO(__VA_ARGS__)

#define ANIMUS_HEXDUMP(eLvl, szTag, pData, ulLen)                                  \
    do {                                                                       \
        if ((eLvl) <= ::animus::codex::K_BUILD_MAX &&                               \
            (long)(eLvl) <= ::animus::codex::g_Level) {                             \
            ::animus::codex::Hexdump((eLvl), (szTag), (pData), (ulLen));            \
        }                                                                      \
    } while (0)

#define ANIMUS_CHECK(eStatusExpr, szWhat)                                          \
    do {                                                                       \
        const ::animus::Status _eS = (eStatusExpr);                              \
        if (_eS != ::animus::Status::OK) {                                       \
            ANIMUS_ERR("%s failed (status=%s)", (szWhat),                        \
                    ::animus::Status_Name(_eS));                                 \
        } else {                                                               \
            ANIMUS_DEBUG("%s ok", (szWhat));                                     \
        }                                                                      \
    } while (0)

#if DBG
#define ANIMUS_TRACE_FN()                                                         \
    ::animus::codex::ScopeTracer _tsaFn_{__FILE__, __LINE__, __FUNCTION__}
#else
#define ANIMUS_TRACE_FN() ((void)0)
#endif
