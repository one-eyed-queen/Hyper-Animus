// SPDX-License-Identifier: MIT
//
// non-paged pool allocation helpers.
//
// All kernel allocations use NonPagedPool with our pool tag so they are visible
// in poolmon / WinDbg "!poolfind". Uses ExAllocatePoolWithTag for Windows 7+
// compatibility (ExAllocatePool2 requires Windows 10 2004+). Zero-on-alloc is
// callers' responsibility; these functions do NOT zero memory.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"

namespace animus::mem {

// 'Anim' in little-endian: 0x6D696E41. Used in all pool allocations so
// "!poolfind Anim" in WinDbg shows every live block we own.
constexpr ULONG POOL_TAG = 'minA';

// Allocate cb bytes from non-paged pool. Returns nullptr on failure.
// Caller must free with Pool_Free. Never call at IRQL > DISPATCH_LEVEL.
inline void* Pool_Alloc(SIZE_T cbSize) {
#pragma warning(suppress: 4996)
    return ExAllocatePoolWithTag(NonPagedPool, cbSize, POOL_TAG);
}

// Free a block returned by Pool_Alloc. Safe to call with nullptr.
inline void Pool_Free(void* pMem) {
    if (pMem)
        ExFreePoolWithTag(pMem, POOL_TAG);
}

// RAII wrapper: owns a single pool-allocated T.
// T must be trivially destructible or have a virtual destructor - we do not
// call the destructor before freeing. Use only for plain data types in the
// kernel (no C++ runtime support for full destruction).
template<typename T>
class PoolBox {
public:
    PoolBox() = default;

    // Allocate and zero-initialise one T.
    static PoolBox Make() {
        PoolBox b;
        b.m_pObj = static_cast<T*>(Pool_Alloc(sizeof(T)));
        if (b.m_pObj)
            RtlZeroMemory(b.m_pObj, sizeof(T));
        return b;
    }

    ~PoolBox() { Reset(); }

    PoolBox(const PoolBox&)            = delete;
    PoolBox& operator=(const PoolBox&) = delete;

    PoolBox(PoolBox&& o) noexcept : m_pObj(o.m_pObj) { o.m_pObj = nullptr; }
    PoolBox& operator=(PoolBox&& o) noexcept {
        if (this != &o) { Reset(); m_pObj = o.m_pObj; o.m_pObj = nullptr; }
        return *this;
    }

    T*       Get()      const { return m_pObj; }
    T*       operator->()    { return m_pObj; }
    const T* operator->() const { return m_pObj; }
    explicit operator bool() const { return m_pObj != nullptr; }

    T* Release() { T* p = m_pObj; m_pObj = nullptr; return p; }
    void Reset()  { Pool_Free(m_pObj); m_pObj = nullptr; }

private:
    T* m_pObj = nullptr;
};

} // namespace animus::mem
