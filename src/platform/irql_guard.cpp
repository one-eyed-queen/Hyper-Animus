// SPDX-License-Identifier: MIT
#include "irql_guard.hpp"

namespace animus::irql {

volatile LONG g_lUnsafeIrqlSkips = 0;

} // namespace animus::irql
