// SPDX-License-Identifier: MIT
//
// log verbosity levels.
#pragma once

namespace animus::codex {

enum class Level : int {
    NONE  = 0,
    ERROR = 1,
    WARN  = 2,
    INFO  = 3,
    DEBUG = 4,
    TRACE = 5,
};

// Compile-time ceiling: Debug build logs to TRACE, Release to INFO.
#if DBG
inline constexpr Level K_BUILD_MAX = Level::TRACE;
#else
inline constexpr Level K_BUILD_MAX = Level::INFO;
#endif

} // namespace animus::codex
