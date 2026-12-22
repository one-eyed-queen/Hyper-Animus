// SPDX-License-Identifier: MIT
//
// Tiny dependency-free check harness for the host-side unit tests.
#pragma once

#include <cstdio>

static int g_nFailures = 0;

#define CHECK(expr)                                                      \
    do {                                                                 \
        if (!(expr)) {                                                   \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);  \
            ++g_nFailures;                                               \
        }                                                                \
    } while (0)

#define REPORT()                                                         \
    do {                                                                 \
        if (g_nFailures) {                                               \
            std::printf("%d check(s) failed\n", g_nFailures);            \
            return 1;                                                    \
        }                                                                \
        std::printf("all checks passed\n");                             \
        return 0;                                                        \
    } while (0)
