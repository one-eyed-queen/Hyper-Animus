// SPDX-License-Identifier: MIT
//
// Minimal C++ runtime surface for kernel-mode TUs.
//
// <new> is not usable here: it pulls the desktop vcruntime.h/CRT headers
// into the kernel build and collides with the WDK's km\crt set under /WX
// (same failure mode as <cstring>). The two operators below are the only
// pieces of <new> this project needs.
#pragma once

#include <ntddk.h>

// Placement new/delete - construct objects into static storage without
// invoking the allocator or registering a destructor with atexit (kernel
// mode has no atexit implementation to link against).
inline void* operator new(size_t, void* pWhere) noexcept {
    return pWhere;
}

inline void operator delete(void*, void*) noexcept {
}

// Global operator delete. MSVC emits a call from every `vector deleting
// destructor' vtable slot, i.e. every class with a virtual destructor
// (IVirtualization backends, Slat backends) whether or not the code ever
// deletes one. Nothing in this driver heap-allocates those objects, so the
// allocator pairing below only has to be sane, not fast.
void __cdecl operator delete(void* p) noexcept;
void __cdecl operator delete(void* p, size_t) noexcept;
