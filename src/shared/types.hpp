// SPDX-License-Identifier: MIT
//
// fixed-width integer aliases and address types.
// naming convention is fixed, don't freelance
#pragma once

#include <ntddk.h>

namespace animus {

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;
using s8 = signed char;
using s16 = signed short;
using s32 = signed int;
using s64 = signed long long;
using i64 = s64;

using uptr = ULONG_PTR;
using Paddr = u64;  // physical address
using Vaddr = u64;  // virtual address

} // namespace animus
