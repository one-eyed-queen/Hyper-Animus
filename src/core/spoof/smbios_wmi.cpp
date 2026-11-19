// SPDX-License-Identifier: MIT
#include "smbios_wmi.hpp"
#include "../process/process_track.hpp"
#include "../../platform/memory/memory_mapper.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::spoof {

namespace {

// The SMBIOS entry point lives on a 16-byte boundary in the legacy BIOS
// window. Chunks overlap by 0x20 bytes so a 32-byte entry-point header can
// never straddle two reads.
constexpr u64 SMBIOS_SCAN_BASE       = 0x000F0000ull;
constexpr u64 SMBIOS_SCAN_END        = 0x000FFFFFull;
constexpr u32 SMBIOS_SCAN_CHUNK      = 512;
constexpr u32 SMBIOS_SCAN_STEP       = SMBIOS_SCAN_CHUNK - 0x20;
constexpr u32 SMBIOS_MAX_STRUCTURES  = 256;
constexpr u32 SMBIOS_MAX_STRING      = 64;    // longest patchable current string
constexpr u32 SMBIOS_MAX_STRING_SET  = 4096;  // malformed-set walk cap

bool Read_Gpa(u64 u64Pa, void* pDst, SIZE_T cbSize) {
    return mem::Read_Physical_Safe(u64Pa, pDst, cbSize);
}

bool Checksum_Zero(const u8* pData, u32 u32Cb) {
    u8 u8Sum = 0;
    for (u32 i = 0; i < u32Cb; ++i)
        u8Sum = static_cast<u8>(u8Sum + pData[i]);
    return u8Sum == 0;
}

// Locate the SMBIOS structure table. Prefers the 64-bit SMBIOS 3.0 entry
// point ("_SM3_") and falls back to the 32-bit 2.x entry point ("_SM_" with
// its "_DMI_" anchor and second checksum). Returns false when no valid entry
// point exists in the BIOS window.
bool Find_Structure_Table(u64& rTablePa) {
    u8 aChunk[SMBIOS_SCAN_CHUNK];
    for (u64 u64Pa = SMBIOS_SCAN_BASE; u64Pa <= SMBIOS_SCAN_END;
         u64Pa += SMBIOS_SCAN_STEP) {
        if (!Read_Gpa(u64Pa, aChunk, sizeof(aChunk)))
            continue;
        for (u32 u32Off = 0; u32Off + 0x20 <= sizeof(aChunk); u32Off += 16) {
            const u8* p = aChunk + u32Off;
            if (p[0] != '_')
                continue;

            // SMBIOS 3.0: "_SM3_" at +0, checksum at +5 over length at +6,
            // table address (u64) at +0x14.
            if (p[1] == 'S' && p[2] == 'M' && p[3] == '3' && p[4] == '_') {
                const u32 u32Len = p[6];
                if (u32Len >= 0x18 && u32Len <= 0x20 &&
                    Checksum_Zero(p, u32Len)) {
                    u64 u64Table = 0;
                    RtlCopyMemory(&u64Table, p + 0x14, sizeof(u64Table));
                    if (u64Table != 0) {
                        rTablePa = u64Table;
                        return true;
                    }
                }
            }

            // SMBIOS 2.x: "_SM_" at +0, checksum at +5 over length at +5,
            // "_DMI_" at +0x10 with its own checksum at +0x15, table
            // address (u32) at +0x18.
            if (p[1] == 'S' && p[2] == 'M' && p[3] == '_') {
                const u32 u32Len = p[5];
                if (u32Len < 0x1F || u32Len > 0x20 ||
                    !Checksum_Zero(p, u32Len))
                    continue;
                if (p[0x10] != '_' || p[0x11] != 'D' || p[0x12] != 'M' ||
                    p[0x13] != 'I' || p[0x14] != '_')
                    continue;
                if (!Checksum_Zero(p + 0x10, 0x0F))
                    continue;
                u32 u32Table = 0;
                RtlCopyMemory(&u32Table, p + 0x18, sizeof(u32Table));
                if (u32Table != 0) {
                    rTablePa = u32Table;
                    return true;
                }
            }
        }
    }
    return false;
}

// Advance past one structure's string set (NUL-terminated strings followed by
// an extra NUL). Bounded so a corrupt table cannot spin the exit path.
bool Skip_String_Set(u64& rPa) {
    bool bPrevNul = false;
    for (u32 i = 0; i < SMBIOS_MAX_STRING_SET; ++i) {
        u8 u8Byte = 0;
        if (!Read_Gpa(rPa, &u8Byte, 1))
            return false;
        ++rPa;
        if (u8Byte == 0) {
            if (bPrevNul)
                return true;
            bPrevNul = true;
        } else {
            bPrevNul = false;
        }
    }
    return false;
}

// Overwrite the caller-selected string fields in place. Replacement text is
// truncated to the original field's length and space-padded, so no length
// byte, checksum or following structure moves. Returns true when at least one
// field was rewritten.
bool Patch_Strings(u64 u64AreaPa, const SmbiosWmiConfig& rCfg) {
    u64 u64Pa = u64AreaPa;
    bool bPatched = false;

    for (u32 i = 0; i < ANIMUS_SMBIOS_MAX_STRINGS; ++i) {
        u32 u32Len = 0;
        u8  u8Byte = 0;
        for (;;) {
            if (!Read_Gpa(u64Pa + u32Len, &u8Byte, 1))
                return false;
            if (u8Byte == 0)
                break;
            if (u32Len + 1 >= SMBIOS_MAX_STRING)
                return false;
            ++u32Len;
        }

        // An empty string means the set has no more entries (or it is the
        // set's terminating NUL). Nothing left to patch.
        if (u32Len == 0)
            break;

        const bool bSelected = (rCfg.u32FieldMask & (1u << i)) != 0 &&
                               i < rCfg.u32StrCount;
        if (bSelected) {
            char aNew[SMBIOS_MAX_STRING];
            RtlFillMemory(aNew, u32Len, ' ');
            for (u32 j = 0;
                 j < u32Len && j + 1 < ANIMUS_SMBIOS_MAX_STR_CHARS &&
                 rCfg.aacStrings[i][j] != 0;
                 ++j)
                aNew[j] = rCfg.aacStrings[i][j];
            aNew[u32Len] = 0;
            if (!mem::Write_Physical(u64Pa, aNew, u32Len + 1))
                return false;
            bPatched = true;
        }

        u64Pa += u32Len + 1;
    }
    return bPatched;
}

// Walk the structure table until Type 1 (System Information) and patch its
// four string fields: 1=Manufacturer, 2=Product Name, 3=Version,
// 4=Serial Number.
bool Patch_Type1(u64 u64TablePa, const SmbiosWmiConfig& rCfg) {
    u64 u64Pa = u64TablePa;
    for (u32 i = 0; i < SMBIOS_MAX_STRUCTURES; ++i) {
        u8 aHdr[4] = {};
        if (!Read_Gpa(u64Pa, aHdr, sizeof(aHdr)))
            return false;
        const u8 u8Type = aHdr[0];
        const u8 u8Len  = aHdr[1];
        if (u8Type == 0x7F)          // end-of-table before Type 1
            return false;
        if (u8Len < 4)               // impossible header
            return false;
        if (u8Type == 1)
            return Patch_Strings(u64Pa + u8Len, rCfg);
        u64Pa += u8Len;
        if (!Skip_String_Set(u64Pa))
            return false;
    }
    return false;
}

} // namespace

static SmbiosWmi g_oSmbiosWmi;

SmbiosWmi& Get_SmbiosWmi() { return g_oSmbiosWmi; }

// Set_Config already took m_oLock on the write side, but Should_Arm and
// Arm_Hardware_Identity (both called from every LP's VM-exit CPUID path,
// already at DISPATCH_LEVEL) read m_oConfig with no lock at all - a
// "half-locked" version of the same unsynchronized-config bug found in
// evade.cpp: looks protected at a glance, but a multi-field
// struct read racing the writer's in-progress assignment can still tear.
Status SmbiosWmi::Set_Config(const SmbiosWmiConfig& rCfg) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    m_oConfig = rCfg;
    KeReleaseSpinLock(&m_oLock, oldIrql);

    // Reconfiguration re-arms the one-shot patch, allowing the caller to
    // apply a new identity without a reboot.
    InterlockedExchange(&m_lArmed, 0);
    return Status::OK;
}

bool SmbiosWmi::Should_Arm(u64 u64Leaf, u64 u64Cr3, u64* pu64Pid) const {
    SmbiosWmiConfig rCfg;
    KeAcquireSpinLockAtDpcLevel(&m_oLock);
    rCfg = m_oConfig;
    KeReleaseSpinLockFromDpcLevel(&m_oLock);
    if (!rCfg.bEnabled) return false;
    if (rCfg.u32StrCount == 0 || rCfg.u32FieldMask == 0) return false;
    if (m_lArmed != 0) return false;
    if (rCfg.u64ActivationLeaf != 0 && u64Leaf != rCfg.u64ActivationLeaf)
        return false;

    u64 u64PidNow = 0;
    const bool bTracked = process::Process_Track().Is_Tracked_Cr3(u64Cr3, &u64PidNow);

    if (rCfg.u64TargetPid == 0) {
        if (pu64Pid) *pu64Pid = 0;
        return true;
    }
    if (rCfg.u64TargetPid == ~0ull) {
        if (pu64Pid) *pu64Pid = u64PidNow;
        return bTracked && process::Process_Track().Is_Tracked_Pid(u64PidNow);
    }
    if (!bTracked || u64PidNow != rCfg.u64TargetPid)
        return false;
    if (pu64Pid) *pu64Pid = u64PidNow;
    return true;
}

Status SmbiosWmi::Arm_Hardware_Identity(u64 u64Cr3, u64 u64Pid) {
    // SMBIOS is machine-scoped, not process-scoped: the scope gate already
    // ran in Should_Arm, and CR3/PID are carried only for symmetric call
    // sites with the other optional layers.
    (void)u64Cr3;
    (void)u64Pid;

    // See platform/irql_guard.hpp. Leaves the one-shot unarmed for one
    // more exit; a later, safe-IRQL CPUID exit still applies the patch.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        ANIMUS_ERR("smbioswmi: skipping hardware-identity arm - host IRQL above DISPATCH_LEVEL");
        return Status::FAILED;
    }

    SmbiosWmiConfig oCfg;
    KeAcquireSpinLockAtDpcLevel(&m_oLock);
    oCfg = m_oConfig;
    KeReleaseSpinLockFromDpcLevel(&m_oLock);
    if (!oCfg.bEnabled || oCfg.u32StrCount == 0)
        return Status::FAILED;

    // One-shot claim: exactly one LP performs the patch per configuration.
    if (InterlockedCompareExchange(&m_lArmed, 1, 0) != 0)
        return Status::OK;

    Status eStatus = Status::FAILED;
    u64 u64Table = 0;
    if (Find_Structure_Table(u64Table) && Patch_Type1(u64Table, oCfg))
        eStatus = Status::OK;

    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    if (eStatus == Status::OK) ++m_u64Arms;
    else                       ++m_u64Rejected;
    KeReleaseSpinLock(&m_oLock, oldIrql);

    // Keep the one-shot armed even on failure: a missing/unpatchable table
    // must not turn every later in-scope CPUID exit into a BIOS-window scan.
    // The caller re-arms explicitly by re-sending the configuration IOCTL.
    if (eStatus == Status::OK)
        ANIMUS_INFO("smbioswmi: caller hardware identity applied");
    else
        ANIMUS_WARN("smbioswmi: no patchable SMBIOS Type 1 table found");

    return eStatus;
}

u64 SmbiosWmi::SmbiosWmi_Arms() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Arms = m_u64Arms;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Arms;
}

u64 SmbiosWmi::SmbiosWmi_Rejected() const {
    KIRQL oldIrql;
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Rejected = m_u64Rejected;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Rejected;
}

} // namespace animus::spoof
