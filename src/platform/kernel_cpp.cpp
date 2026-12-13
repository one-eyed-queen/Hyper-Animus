// SPDX-License-Identifier: MIT
//
// Global operator delete for the kernel driver.
//
// The compiler emits a sized-delete call from every class vtable with a
// virtual destructor (`vector deleting destructor'), so these definitions
// are required to link even though the driver never deletes a polymorphic
// object. ExFreePool is the matching allocator only for objects created
// with the pool `operator new' pattern - no such object exists today.
#include <ntddk.h>

void __cdecl operator delete(void* p) noexcept {
    if (p) ExFreePool(p);
}

void __cdecl operator delete(void* p, size_t) noexcept {
    if (p) ExFreePool(p);
}
