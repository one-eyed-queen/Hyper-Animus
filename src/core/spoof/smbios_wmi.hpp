// SPDX-License-Identifier: MIT
//
// optional SMBIOS spoof. caller hands us the Manufacturer/Product/Version/
// Serial strings - nothing baked in. when the layer is on and a cpuid exit
// hits the caller's activation leaf (or no leaf gate), we find the guest
// SMBIOS entry point and overwrite the Type 1 string set in place.
//
// in-place on purpose: moving the tables would mean fixing every firmware
// pointer into them. each new string gets truncated to the old length and
// space padded so layout/lengths/checksums stay valid.
//
// off by default, all caller-configured. one-shot per config (stays armed
// till reconfigured). no alloc, no waits - physical r/w goes through
// Read_Physical_Safe/Write_Physical (MmMapIoSpace, which can map the
// legacy BIOS window MmCopyMemory won't). a bad table (checksum, length,
// unterminated string set) aborts without writing anything.
//
// heads up: the scan only checks the legacy 0xF0000-0xFFFFF window. almost
// every x86-64 UEFI box still shadows the entry point there (same thing
// dmidecode leans on) but the spec doesn't promise it. firmware that only
// exposes SMBIOS via the EFI config table finds nothing - we fail clean
// (FAILED + a warning, no write) rather then misbehave. reading the EFI
// config table would need EFI runtime-services plumbing we don't have.

#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::spoof {

// Type 1 (System Information) carries exactly these four string fields.
constexpr u32 ANIMUS_SMBIOS_MAX_STRINGS   = 4;
constexpr u32 ANIMUS_SMBIOS_MAX_STR_CHARS = 32;

struct SmbiosWmiConfig {
    bool bEnabled          = false;
    u32  u32FieldMask      = 0xFu;  // bit0=Manufacturer bit1=Product bit2=Version bit3=Serial
    u32  u32StrCount       = 0;     // populated entries in aacStrings (0..ANIMUS_SMBIOS_MAX_STRINGS)
    u64  u64ActivationLeaf = 0;     // 0 = no CPUID gate (arm on first in-scope exit)
    u64  u64TargetPid      = 0;     // 0 = all; ~0 = process-finder registry set; else pid
    char aacStrings[ANIMUS_SMBIOS_MAX_STRINGS][ANIMUS_SMBIOS_MAX_STR_CHARS] = {};
};

class SmbiosWmi {
public:
    // Replace the configuration wholesale. Resets the one-shot armed state so
    // the next matching exit re-applies the (possibly new) strings.
    static Status Set_Config(const SmbiosWmiConfig& rCfg);

    const SmbiosWmiConfig& Get_Config() const { return m_oConfig; }

    // Cheap gate for the CPUID exit path: enabled, not yet armed, the leaf
    // matches the caller's activation leaf (when one is set), and the issuing
    // process is inside the caller's PID scope.
    bool Should_Arm(u64 u64Leaf, u64 u64Cr3, u64* pu64Pid = nullptr) const;

    // Locate the SMBIOS entry point and patch the Type 1 string set. Only the
    // first caller to reach this arms the layer; concurrent callers no-op.
    // Returns Status::OK when the strings were applied (or already armed),
    // Status::FAILED / NOT_SUPPORTED when the table could not be patched.
    Status Arm_Hardware_Identity(u64 u64Cr3, u64 u64Pid);

    u64 SmbiosWmi_Arms() const;
    u64 SmbiosWmi_Rejected() const;

    // True once the current configuration's one-shot patch has been claimed
    // (whether it succeeded or gave up on an unpatchable table).
    bool Is_Armed() const { return m_lArmed != 0; }

private:
    SmbiosWmiConfig m_oConfig = {};
    // mutable: Should_Arm and the stats readers are const but still need
    // to take this lock - see Set_Config/Should_Arm in smbios_wmi.cpp.
    mutable KSPIN_LOCK m_oLock = {};
    volatile LONG   m_lArmed  = 0;
    u64             m_u64Arms = 0;
    u64             m_u64Rejected = 0;
};

SmbiosWmi& SmbiosWmi();

} // namespace animus::spoof
