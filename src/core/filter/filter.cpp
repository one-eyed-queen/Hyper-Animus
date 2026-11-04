// SPDX-License-Identifier: MIT
#include "filter.hpp"
#include "../../platform/codex/codex.hpp"

namespace animus::filter {

// =======================================================================
// MsrFilter - VMX helpers
// =======================================================================

namespace {

// Returns byte-offset and bit-mask inside the VMX MSR bitmap, or false if
// the MSR does not fall in either the low or high range.
bool Vmx_Msr_Locate(u32 u32Msr, bool bWrite,
                     u32& ru32Byte, u8& ru8Mask) {
    u32 u32Base   = 0;
    u32 u32Offset = 0;

    if (u32Msr <= 0x1FFF) {
        u32Base   = bWrite ? 0x800 : 0x000;
        u32Offset = u32Msr;
    } else if (u32Msr >= 0xC0000000 && u32Msr <= 0xC0001FFF) {
        u32Base   = bWrite ? 0xC00 : 0x400;
        u32Offset = u32Msr - 0xC0000000;
    } else {
        return false;
    }

    ru32Byte = u32Base + (u32Offset / 8);
    ru8Mask  = static_cast<u8>(1u << (u32Offset % 8));
    return true;
}

// Returns byte-offset and the 2-bit mask inside the SVM MSRPM, or false.
// SVM uses 2 bits per MSR: bit 0 = read intercept, bit 1 = write intercept.
bool Svm_Msr_Locate(u32 u32Msr, u32& ru32Byte, u32& ru32BitBase) {
    u32 u32RangeBase = 0;
    u32 u32Index     = 0;

    if (u32Msr <= 0x1FFF) {
        u32RangeBase = 0x0000;
        u32Index     = u32Msr;
    } else if (u32Msr >= 0xC0000000 && u32Msr <= 0xC0001FFF) {
        u32RangeBase = 0x0800;
        u32Index     = u32Msr - 0xC0000000;
    } else if (u32Msr >= 0xC0010000 && u32Msr <= 0xC0011FFF) {
        u32RangeBase = 0x1000;
        u32Index     = u32Msr - 0xC0010000;
    } else {
        return false;
    }

    // 2 bits per MSR -> 4 MSRs per byte
    const u32 u32BitPos = u32Index * 2;
    ru32Byte    = u32RangeBase + (u32BitPos / 8);
    ru32BitBase = u32BitPos % 8;
    return true;
}

} // namespace

void MsrFilter::Set_Vmx_Intercept(void* pBitmap, u32 u32Msr,
                                   bool bRead, bool bWrite) {
    auto* pBytes = static_cast<u8*>(pBitmap);

    if (bRead) {
        u32 u32Byte = 0; u8 u8Mask = 0;
        if (Vmx_Msr_Locate(u32Msr, false, u32Byte, u8Mask))
            pBytes[u32Byte] |= u8Mask;
        else
            ANIMUS_WARN("MSR 0x%x out of VMX bitmap range (read)", u32Msr);
    }
    if (bWrite) {
        u32 u32Byte = 0; u8 u8Mask = 0;
        if (Vmx_Msr_Locate(u32Msr, true, u32Byte, u8Mask))
            pBytes[u32Byte] |= u8Mask;
        else
            ANIMUS_WARN("MSR 0x%x out of VMX bitmap range (write)", u32Msr);
    }
}

void MsrFilter::Clear_Vmx_Intercept(void* pBitmap, u32 u32Msr,
                                     bool bRead, bool bWrite) {
    auto* pBytes = static_cast<u8*>(pBitmap);

    if (bRead) {
        u32 u32Byte = 0; u8 u8Mask = 0;
        if (Vmx_Msr_Locate(u32Msr, false, u32Byte, u8Mask))
            pBytes[u32Byte] &= ~u8Mask;
    }
    if (bWrite) {
        u32 u32Byte = 0; u8 u8Mask = 0;
        if (Vmx_Msr_Locate(u32Msr, true, u32Byte, u8Mask))
            pBytes[u32Byte] &= ~u8Mask;
    }
}

// =======================================================================
// MsrFilter - SVM helpers
// =======================================================================

void MsrFilter::Set_Svm_Intercept(void* pMsrpm, u32 u32Msr,
                                   bool bRead, bool bWrite) {
    auto* pBytes = static_cast<u8*>(pMsrpm);
    u32 u32Byte = 0, u32BitBase = 0;

    if (!Svm_Msr_Locate(u32Msr, u32Byte, u32BitBase)) {
        ANIMUS_WARN("MSR 0x%x out of SVM MSRPM range", u32Msr);
        return;
    }

    if (bRead)
        pBytes[u32Byte] |= static_cast<u8>(1u << u32BitBase);
    if (bWrite)
        pBytes[u32Byte] |= static_cast<u8>(1u << (u32BitBase + 1));
}

void MsrFilter::Clear_Svm_Intercept(void* pMsrpm, u32 u32Msr,
                                     bool bRead, bool bWrite) {
    auto* pBytes = static_cast<u8*>(pMsrpm);
    u32 u32Byte = 0, u32BitBase = 0;

    if (!Svm_Msr_Locate(u32Msr, u32Byte, u32BitBase))
        return;

    if (bRead)
        pBytes[u32Byte] &= ~static_cast<u8>(1u << u32BitBase);
    if (bWrite)
        pBytes[u32Byte] &= ~static_cast<u8>(1u << (u32BitBase + 1));
}

// =======================================================================
// CpuidFilter
// =======================================================================

Status CpuidFilter::Register(u32 u32Leaf, u32 u32Subleaf,
                              CpuidFilterFn pfnFilter, void* pCtx) {
    // Re-registering the same filter must not consume another slot. Four
    // modules register at Init and again on config changes; with append-only
    // registration the 16-entry table filled up silently and later filters
    // were dropped with no caller ever seeing a Status. The chain is keyed
    // by leaf+subleaf+callback+context so distinct filters on the same leaf
    // still all apply.
    for (u32 i = 0; i < m_u32Count; ++i) {
        auto& rExisting = m_aFilters[i];
        if (rExisting.u32Leaf == u32Leaf && rExisting.u32Subleaf == u32Subleaf &&
            rExisting.pfnFilter == pfnFilter && rExisting.pCtx == pCtx) {
            rExisting.bActive = true;
            return Status::OK;
        }
    }

    if (m_u32Count >= MAX_FILTERS)
        return Status::OUT_OF_MEMORY;

    auto& rEntry      = m_aFilters[m_u32Count++];
    rEntry.u32Leaf     = u32Leaf;
    rEntry.u32Subleaf  = u32Subleaf;
    rEntry.pfnFilter   = pfnFilter;
    rEntry.pCtx        = pCtx;
    rEntry.bActive     = true;
    return Status::OK;
}

void CpuidFilter::Apply(u32 u32Leaf, u32 u32Subleaf,
                         CpuidResult& rResult, u64 u64GuestCr3) const {
    for (u32 i = 0; i < m_u32Count; ++i) {
        const auto& rEntry = m_aFilters[i];
        if (!rEntry.bActive)
            continue;
        if (rEntry.u32Leaf != u32Leaf)
            continue;
        if (rEntry.u32Subleaf != SUBLEAF_ANY && rEntry.u32Subleaf != u32Subleaf)
            continue;
        if (rEntry.pfnFilter(u32Leaf, u32Subleaf, rResult, rEntry.pCtx, u64GuestCr3))
            break;
    }
}

void CpuidFilter::Clear() {
    for (u32 i = 0; i < MAX_FILTERS; ++i)
        m_aFilters[i].bActive = false;
    m_u32Count = 0;
}

bool CpuidFilter::Filter_Hide_Hv_Bit(u32 u32Leaf, u32,
                                      CpuidResult& rResult, void*, u64) {
    if (u32Leaf == 1) {
        rResult.u32Ecx &= ~(1u << 31);
        return false;
    }
    return false;
}

bool CpuidFilter::Filter_Hv_Vendor(u32 u32Leaf, u32,
                                    CpuidResult& rResult, void*, u64) {
    if (u32Leaf == 0x40000000) {
        rResult.u32Eax = 0x40000001;
        // "HyperAnimus" = "Hype" "rAni" "mus\0"
        rResult.u32Ebx = 'e' << 24 | 'p' << 16 | 'y' << 8 | 'H';
        rResult.u32Ecx = 'i' << 24 | 'n' << 16 | 'A' << 8 | 'r';
        rResult.u32Edx = '\0' << 24 | 's' << 16 | 'u' << 8 | 'm';
        return true;
    }
    return false;
}

// =======================================================================
// IoFilter - VMX helpers
// =======================================================================

void IoFilter::Set_Vmx_Intercept(void* pBitmapA, void* pBitmapB,
                                  u16 u16Port) {
    u8* pBitmap;
    u16 u16Offset;

    if (u16Port < 0x8000) {
        pBitmap  = static_cast<u8*>(pBitmapA);
        u16Offset = u16Port;
    } else {
        pBitmap  = static_cast<u8*>(pBitmapB);
        u16Offset = static_cast<u16>(u16Port - 0x8000);
    }

    pBitmap[u16Offset / 8] |= static_cast<u8>(1u << (u16Offset % 8));
}

void IoFilter::Clear_Vmx_Intercept(void* pBitmapA, void* pBitmapB,
                                    u16 u16Port) {
    u8* pBitmap;
    u16 u16Offset;

    if (u16Port < 0x8000) {
        pBitmap  = static_cast<u8*>(pBitmapA);
        u16Offset = u16Port;
    } else {
        pBitmap  = static_cast<u8*>(pBitmapB);
        u16Offset = static_cast<u16>(u16Port - 0x8000);
    }

    pBitmap[u16Offset / 8] &= ~static_cast<u8>(1u << (u16Offset % 8));
}

// =======================================================================
// IoFilter - SVM helpers
// =======================================================================

void IoFilter::Set_Svm_Intercept(void* pIopm, u16 u16Port) {
    auto* pBytes = static_cast<u8*>(pIopm);
    pBytes[u16Port / 8] |= static_cast<u8>(1u << (u16Port % 8));
}

void IoFilter::Clear_Svm_Intercept(void* pIopm, u16 u16Port) {
    auto* pBytes = static_cast<u8*>(pIopm);
    pBytes[u16Port / 8] &= ~static_cast<u8>(1u << (u16Port % 8));
}

} // namespace animus::filter
