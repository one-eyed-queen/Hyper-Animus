// SPDX-License-Identifier: MIT
//
// MSR bitmap, CPUID filter, and I/O port bitmap control.
//
// Provides vendor-neutral helpers that manipulate the raw bitmaps both the
// VMX and SVM backends already allocate. Callers pass the bitmap pointer;
// these helpers compute byte/bit offsets and set/clear bits.
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::filter {

// -----------------------------------------------------------------------
// MSR Bitmap Manager
// -----------------------------------------------------------------------
// VMX layout (4 KB = 0x1000):
//   0x000-0x3FF  Read  bitmap, low  range (MSRs 0x0000_0000 - 0x0000_1FFF)
//   0x400-0x7FF  Read  bitmap, high range (MSRs 0xC000_0000 - 0xC000_1FFF)
//   0x800-0xBFF  Write bitmap, low  range (MSRs 0x0000_0000 - 0x0000_1FFF)
//   0xC00-0xFFF  Write bitmap, high range (MSRs 0xC000_0000 - 0xC000_1FFF)
//   1 bit per MSR.  Bit set = intercept that access.
//
// SVM MSRPM layout (8 KB = 0x2000):
//   0x0000-0x07FF  MSRs 0x0000_0000 - 0x0000_1FFF
//   0x0800-0x0FFF  MSRs 0xC000_0000 - 0xC000_1FFF
//   0x1000-0x17FF  MSRs 0xC001_0000 - 0xC001_1FFF
//   0x1800-0x1FFF  Reserved
//   2 bits per MSR: bit 0 = read intercept, bit 1 = write intercept.

class MsrFilter {
public:
    static void Set_Vmx_Intercept(void* pBitmap, u32 u32Msr,
                                  bool bRead, bool bWrite);
    static void Clear_Vmx_Intercept(void* pBitmap, u32 u32Msr,
                                    bool bRead, bool bWrite);

    static void Set_Svm_Intercept(void* pMsrpm, u32 u32Msr,
                                  bool bRead, bool bWrite);
    static void Clear_Svm_Intercept(void* pMsrpm, u32 u32Msr,
                                    bool bRead, bool bWrite);
};

// -----------------------------------------------------------------------
// CPUID Filter
// -----------------------------------------------------------------------
// Registered callbacks can inspect and modify CPUID results before the
// exit handler returns them to the guest.  Up to MAX_FILTERS entries.

struct CpuidResult {
    u32 u32Eax;
    u32 u32Ebx;
    u32 u32Ecx;
    u32 u32Edx;
};

// Return true to consume (stop further filters), false to continue chain.
// u64GuestCr3 is the current guest CR3 at the CPUID exit that triggered
// this filter chain - needed by process-scoped filters (see
// IVirtualization::CpuidOverride::u64TargetPid) to resolve "is this the
// target process right now" via process::Process_Track. Filters that
// don't care about process scope just ignore the parameter.
using CpuidFilterFn = bool (*)(u32 u32Leaf, u32 u32Subleaf,
                               CpuidResult& rResult, void* pCtx,
                               u64 u64GuestCr3);

class CpuidFilter {
public:
    static constexpr u32 SUBLEAF_ANY = 0xFFFFFFFFu;

    Status Register(u32 u32Leaf, u32 u32Subleaf,
                    CpuidFilterFn pfnFilter, void* pCtx = nullptr);
    void   Apply(u32 u32Leaf, u32 u32Subleaf, CpuidResult& rResult,
                 u64 u64GuestCr3 = 0) const;
    void   Clear();

    // Built-in filters - register with Register() to activate.
    static bool Filter_Hide_Hv_Bit(u32 u32Leaf, u32 u32Subleaf,
                                   CpuidResult& rResult, void* pCtx, u64 u64GuestCr3);
    static bool Filter_Hv_Vendor(u32 u32Leaf, u32 u32Subleaf,
                                 CpuidResult& rResult, void* pCtx, u64 u64GuestCr3);

private:
    static constexpr u32 MAX_FILTERS = 16;

    struct FilterEntry {
        u32            u32Leaf;
        u32            u32Subleaf;
        CpuidFilterFn  pfnFilter;
        void*          pCtx;
        bool           bActive;
    };

    FilterEntry m_aFilters[MAX_FILTERS] = {};
    u32         m_u32Count              = 0;
};

// -----------------------------------------------------------------------
// I/O Port Bitmap
// -----------------------------------------------------------------------
// VMX: two 4 KB bitmaps (bitmap A = ports 0x0000-0x7FFF,
//      bitmap B = ports 0x8000-0xFFFF).  1 bit per port.
// SVM: 12 KB IOPM.  1 bit per port (only first 8 KB are meaningful for
//      the 64 K port space; the last 4 KB is required padding by AMD).

class IoFilter {
public:
    static void Set_Vmx_Intercept(void* pBitmapA, void* pBitmapB, u16 u16Port);
    static void Clear_Vmx_Intercept(void* pBitmapA, void* pBitmapB, u16 u16Port);

    static void Set_Svm_Intercept(void* pIopm, u16 u16Port);
    static void Clear_Svm_Intercept(void* pIopm, u16 u16Port);
};

} // namespace animus::filter
