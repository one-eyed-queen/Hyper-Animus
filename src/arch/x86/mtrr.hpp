// SPDX-License-Identifier: MIT
//
// MTRR reader for MTRR-aware EPT memory type assignment.
// Reads IA32_MTRRCAP, IA32_MTRR_DEF_TYPE, fixed-range and variable-range
// MTRRs at init time; Query_Type() resolves the effective cache type for
// any physical address.  Intel SDM Vol 3 Ch 12 / AMD APM Vol 2 Ch 7.
#pragma once

#include "../../shared/types.hpp"
#include "../../platform/cpu/msr.hpp"

namespace animus::x86 {

// Memory types (Intel SDM Table 12-2 / AMD APM Table 7-4).
constexpr u8 MTRR_TYPE_UC = 0;
constexpr u8 MTRR_TYPE_WC = 1;
constexpr u8 MTRR_TYPE_WT = 4;
constexpr u8 MTRR_TYPE_WP = 5;
constexpr u8 MTRR_TYPE_WB = 6;

// MTRR MSR numbers.
constexpr u32 MSR_MTRRCAP          = 0xFE;
constexpr u32 MSR_MTRR_DEF_TYPE    = 0x2FF;
constexpr u32 MSR_MTRR_FIX64K_00000 = 0x250;
constexpr u32 MSR_MTRR_FIX16K_80000 = 0x258;
constexpr u32 MSR_MTRR_FIX16K_A0000 = 0x259;
constexpr u32 MSR_MTRR_FIX4K_C0000  = 0x268;  // 0x268..0x26F
constexpr u32 MSR_MTRR_PHYSBASE0   = 0x200;
constexpr u32 MSR_MTRR_PHYSMASK0   = 0x201;

// IA32_MTRR_DEF_TYPE fields.
constexpr u64 MTRR_DEF_TYPE_E  = 1ull << 11;  // MTRRs enabled
constexpr u64 MTRR_DEF_TYPE_FE = 1ull << 10;  // fixed-range MTRRs enabled

static constexpr u32 MAX_VAR_MTRRS = 10;

class MtrrState {
public:
    void Init() {
        const u64 u64Cap = cpu::Read_Msr(MSR_MTRRCAP);
        m_cVarMtrrs = static_cast<u32>(u64Cap & 0xFF);
        if (m_cVarMtrrs > MAX_VAR_MTRRS)
            m_cVarMtrrs = MAX_VAR_MTRRS;
        m_bHasFixedRange = !!(u64Cap & (1ull << 8));

        const u64 u64Def = cpu::Read_Msr(MSR_MTRR_DEF_TYPE);
        m_bEnabled      = !!(u64Def & MTRR_DEF_TYPE_E);
        m_bFixedEnabled = !!(u64Def & MTRR_DEF_TYPE_FE);
        m_u8Default     = static_cast<u8>(u64Def & 0xFF);

        if (!m_bEnabled)
            return;

        if (m_bHasFixedRange && m_bFixedEnabled)
            Read_Fixed_Ranges();

        for (u32 i = 0; i < m_cVarMtrrs; ++i) {
            m_aVarBase[i] = cpu::Read_Msr(MSR_MTRR_PHYSBASE0 + i * 2);
            m_aVarMask[i] = cpu::Read_Msr(MSR_MTRR_PHYSMASK0 + i * 2);
        }
    }

    u8 Query_Type(Paddr pa) const {
        if (!m_bEnabled)
            return MTRR_TYPE_UC;

        // Fixed-range MTRRs cover 0x00000-0xFFFFF (first 1 MB).
        if (pa < 0x100000 && m_bHasFixedRange && m_bFixedEnabled) {
            const u8 u8T = Query_Fixed(pa);
            if (u8T != 0xFF)
                return u8T;
        }

        return Query_Variable(pa);
    }

private:
    bool m_bEnabled      = false;
    bool m_bFixedEnabled = false;
    bool m_bHasFixedRange = false;
    u8   m_u8Default     = MTRR_TYPE_UC;
    u32  m_cVarMtrrs     = 0;

    // Fixed-range types: 88 bytes covering 0-1MB.
    //   0x250: 64KB * 8 = 512KB  (0x00000-0x7FFFF)
    //   0x258: 16KB * 8 = 128KB  (0x80000-0x9FFFF)
    //   0x259: 16KB * 8 = 128KB  (0xA0000-0xBFFFF)
    //   0x268-0x26F: 4KB * 8 each = 256KB total (0xC0000-0xFFFFF)
    u8 m_aFixed[88] = {};

    u64 m_aVarBase[MAX_VAR_MTRRS] = {};
    u64 m_aVarMask[MAX_VAR_MTRRS] = {};

    void Read_Fixed_Ranges() {
        u32 idx = 0;
        // 64KB ranges: MSR 0x250 -> 8 entries covering 0x00000-0x7FFFF
        Unpack_Msr(cpu::Read_Msr(MSR_MTRR_FIX64K_00000), idx);
        // 16KB ranges: MSRs 0x258, 0x259 -> 16 entries covering 0x80000-0xBFFFF
        Unpack_Msr(cpu::Read_Msr(MSR_MTRR_FIX16K_80000), idx);
        Unpack_Msr(cpu::Read_Msr(MSR_MTRR_FIX16K_A0000), idx);
        // 4KB ranges: MSRs 0x268-0x26F -> 64 entries covering 0xC0000-0xFFFFF
        for (u32 msr = MSR_MTRR_FIX4K_C0000; msr <= 0x26F; ++msr)
            Unpack_Msr(cpu::Read_Msr(msr), idx);
    }

    void Unpack_Msr(u64 u64Val, u32& rIdx) {
        for (u32 b = 0; b < 8 && rIdx < 88; ++b, ++rIdx)
            m_aFixed[rIdx] = static_cast<u8>((u64Val >> (b * 8)) & 0xFF);
    }

    u8 Query_Fixed(Paddr pa) const {
        if (pa < 0x80000) {
            // 64KB granularity: entry = pa / 64KB
            return m_aFixed[static_cast<u32>(pa >> 16)];
        }
        if (pa < 0xC0000) {
            // 16KB granularity: base index = 8, entry = (pa - 0x80000) / 16KB
            return m_aFixed[8 + static_cast<u32>((pa - 0x80000) >> 14)];
        }
        // 4KB granularity: base index = 24, entry = (pa - 0xC0000) / 4KB
        return m_aFixed[24 + static_cast<u32>((pa - 0xC0000) >> 12)];
    }

    u8 Query_Variable(Paddr pa) const {
        u8  u8Result    = 0xFF;  // sentinel: no match yet
        bool bHasMatch  = false;

        for (u32 i = 0; i < m_cVarMtrrs; ++i) {
            if (!(m_aVarMask[i] & (1ull << 11)))
                continue;  // this MTRR pair is not valid

            const u64 u64Mask = m_aVarMask[i] & 0x000FFFFF'FFFFF000ull;
            const u64 u64Base = m_aVarBase[i] & 0x000FFFFF'FFFFF000ull;
            const u8  u8Type  = static_cast<u8>(m_aVarBase[i] & 0xFF);

            if ((pa & u64Mask) != (u64Base & u64Mask))
                continue;  // address not in this range

            if (!bHasMatch) {
                u8Result = u8Type;
                bHasMatch = true;
                continue;
            }

            // Overlap resolution (Intel SDM 12.11.4.1):
            // UC wins over any type.
            if (u8Type == MTRR_TYPE_UC || u8Result == MTRR_TYPE_UC) {
                u8Result = MTRR_TYPE_UC;
            }
            // WT + WB = WT.
            else if ((u8Type == MTRR_TYPE_WT && u8Result == MTRR_TYPE_WB) ||
                     (u8Type == MTRR_TYPE_WB && u8Result == MTRR_TYPE_WT)) {
                u8Result = MTRR_TYPE_WT;
            }
            // Same type: keep it.
            else if (u8Type == u8Result) {
                // no change
            }
            // Otherwise: undefined -> UC as safe fallback.
            else {
                u8Result = MTRR_TYPE_UC;
            }
        }

        return bHasMatch ? u8Result : m_u8Default;
    }
};

} // namespace animus::x86
