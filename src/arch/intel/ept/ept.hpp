// SPDX-License-Identifier: MIT
#pragma once

#include "../../../core/slat.hpp"
#include "../../../platform/codex/codex.hpp"

namespace animus::intel {

constexpr u64 EPT_R     = 1ull << 0;
constexpr u64 EPT_W     = 1ull << 1;
constexpr u64 EPT_X     = 1ull << 2;
constexpr u64 EPT_RWX   = EPT_R | EPT_W | EPT_X;
constexpr u64 EPT_MT_WB = 6ull << 3;
constexpr u64 EPT_MT_MASK = 7ull << 3;
constexpr u64 EPT_LARGE = 1ull << 7;

inline constexpr u64 Ept_Mt(u8 u8Type) { return (static_cast<u64>(u8Type) & 7) << 3; }

class EptSlat final : public ISlat {
public:
    ~EptSlat() override;

    Status Build_Identity_Map() override;
    void   Release() override;
    Status Map_Page(Paddr paGpa, Paddr paHpa) override;
    Status Map_Page_Perm(Paddr paGpa, Paddr paHpa, u8 u8Perms) override;
    Status Set_Permissions(Paddr paGpa, u8 u8Perms) override;
    u8     Get_Permissions(Paddr paGpa) const override;
    Paddr  Root_Pointer() const override;
    void   Invalidate() override;

    // EPT's R/W/X bits are independent of each other, so R=0,X=1 is a real,
    // hardware-enforced execute-only page.
    bool   Has_Execute_Only() const override { return true; }

private:
    static constexpr u32 MAX_TABLES = 600;

    u64*  m_apTables[MAX_TABLES] = {};
    Paddr m_aPa[MAX_TABLES]      = {};
    u32   m_cTables    = 0;
    u32   m_u32GbCount = 0;
    Paddr m_paEptp     = 0;

    u64*  Alloc_Page(Paddr& rPa);
    u64*  Virt_For_Phys(Paddr pa) const;
};

} // namespace animus::intel
