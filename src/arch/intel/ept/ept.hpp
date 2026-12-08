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
// Execute access for user-mode linear addresses - only consulted by
// hardware when the VMCS secondary control "mode-based execute control for
// EPT" is set (Intel SDM Vol 3C 24.6.2, Table 24-7, bit 22). With that
// control on, EPT_X above becomes the supervisor-mode (CPL0) execute bit
// and this becomes the independent user-mode (CPL3) one. With it off, this
// bit is simply ignored - safe to carry even when Build_Identity_Map's
// large-page entries never set it.
constexpr u64 EPT_XU    = 1ull << 10;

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

    // Set by the backend right after it probes the VMCS secondary-control
    // capability MSR for MBE (CPU_BASED2_MBEC) and decides whether to
    // request it - this class has no VMCS of its own to read that back
    // from. Must be set before any Map_Page_Perm_Split_Exec call; calling
    // it with the control not actually live in the VMCS would program a
    // bit (EPT_XU) hardware isn't consulting, silently granting full exec
    // instead of the intended split.
    void   Set_Mode_Based_Execute(bool bEnabled) { m_bMbecEnabled = bEnabled; }
    bool   Has_Mode_Based_Execute() const override { return m_bMbecEnabled; }
    Status Map_Page_Perm_Split_Exec(Paddr paGpa, Paddr paHpa, u8 u8BasePerms,
                                     bool bKernelExec, bool bUserExec) override;

private:
    static constexpr u32 MAX_TABLES = 600;

    u64*  m_apTables[MAX_TABLES] = {};
    Paddr m_aPa[MAX_TABLES]      = {};
    u32   m_cTables    = 0;
    u32   m_u32GbCount = 0;
    Paddr m_paEptp     = 0;
    bool  m_bMbecEnabled = false;

    u64*  Alloc_Page(Paddr& rPa);
    u64*  Virt_For_Phys(Paddr pa) const;
};

} // namespace animus::intel
