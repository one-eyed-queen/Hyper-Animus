// SPDX-License-Identifier: MIT
//
// fixed-width integer aliases and address types.
// naming convention is fixed, don't freelance
#pragma once

#if defined(_KERNEL_MODE)
#  include <ntddk.h>
#else
// User-mode: ULONG_PTR comes from windows.h. The new user-mode compiler
// (src/script/compiler.cpp) pulls bytecode.hpp -> this file into AnimusCli;
// without this gate it would transitively pull ntddk.h into a user-mode TU
// and fail the build. Kernel-side behavior is unchanged — _KERNEL_MODE is
// set in Animus.vcxproj and every ntddk-using kernel path keeps the same
// header it always had.
#  include <windows.h>
#endif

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
