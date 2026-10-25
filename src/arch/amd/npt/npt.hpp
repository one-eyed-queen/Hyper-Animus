// SPDX-License-Identifier: MIT
#pragma once

#include "../../../core/slat.hpp"
#include "../../../platform/codex/codex.hpp"

namespace animus::amd {

constexpr u64 NPT_P     = 1ull << 0;
constexpr u64 NPT_RW    = 1ull << 1;
constexpr u64 NPT_US    = 1ull << 2;
constexpr u64 NPT_LARGE = 1ull << 7;

class NptSlat final : public ISlat {
public:
    ~NptSlat() override;

    Status Build_Identity_Map() override;
    void   Release() override;
    Status Map_Page(Paddr paGpa, Paddr paHpa) override;
    Status Map_Page_Perm(Paddr paGpa, Paddr paHpa, u8 u8Perms) override;
    Status Set_Permissions(Paddr paGpa, u8 u8Perms) override;
    u8     Get_Permissions(Paddr paGpa) const override;
    Paddr  Root_Pointer() const override;
    void   Invalidate() override;

    // No independent read bit in this format - see ISlat::Has_Execute_Only.
    bool   Has_Execute_Only() const override { return false; }

private:
    static constexpr u32 MAX_TABLES = 600;

    u64*  m_apTables[MAX_TABLES] = {};
    Paddr m_aPa[MAX_TABLES]      = {};
    u32   m_cTables    = 0;
    u32   m_u32GbCount = 0;
    Paddr m_paRoot     = 0;

    u64*  Alloc_Page(Paddr& rPa);
    u64*  Virt_For_Phys(Paddr pa) const;
};

} // namespace animus::amd
