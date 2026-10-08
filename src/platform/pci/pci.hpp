// SPDX-License-Identifier: MIT
//
// PCI Configuration Space access via CAM (I/O ports 0xCF8/0xCFC).
//
// Provides read/write to PCI configuration registers using the legacy
// Configuration Address Mechanism. Sufficient for discovering devices and
// reading BARs, capabilities, etc. in kernel mode.
#pragma once

#include "../../shared/types.hpp"

namespace animus::pci {

constexpr u16 CFGADR = 0x0CF8;
constexpr u16 CFGDAT = 0x0CFC;

inline u32 Make_Address(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off) {
    return 0x80000000u |
           (static_cast<u32>(u8Bus) << 16) |
           (static_cast<u32>(u8Dev & 0x1F) << 11) |
           (static_cast<u32>(u8Fn  & 0x07) << 8)  |
           (u8Off & 0xFC);
}

inline u8 Read_Byte(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off) {
    __outdword(CFGADR, Make_Address(u8Bus, u8Dev, u8Fn, u8Off));
    return __inbyte(static_cast<u16>(CFGDAT + (u8Off & 3)));
}

inline u16 Read_Word(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off) {
    __outdword(CFGADR, Make_Address(u8Bus, u8Dev, u8Fn, u8Off));
    return __inword(static_cast<u16>(CFGDAT + (u8Off & 2)));
}

inline u32 Read_Dword(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off) {
    __outdword(CFGADR, Make_Address(u8Bus, u8Dev, u8Fn, u8Off));
    return __indword(CFGDAT);
}

inline void Write_Byte(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off, u8 u8Val) {
    __outdword(CFGADR, Make_Address(u8Bus, u8Dev, u8Fn, u8Off));
    __outbyte(static_cast<u16>(CFGDAT + (u8Off & 3)), u8Val);
}

inline void Write_Word(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off, u16 u16Val) {
    __outdword(CFGADR, Make_Address(u8Bus, u8Dev, u8Fn, u8Off));
    __outword(static_cast<u16>(CFGDAT + (u8Off & 2)), u16Val);
}

inline void Write_Dword(u8 u8Bus, u8 u8Dev, u8 u8Fn, u8 u8Off, u32 u32Val) {
    __outdword(CFGADR, Make_Address(u8Bus, u8Dev, u8Fn, u8Off));
    __outdword(CFGDAT, u32Val);
}

inline u16 Vendor_Id(u8 u8Bus, u8 u8Dev, u8 u8Fn) {
    return Read_Word(u8Bus, u8Dev, u8Fn, 0x00);
}

inline u16 Device_Id(u8 u8Bus, u8 u8Dev, u8 u8Fn) {
    return Read_Word(u8Bus, u8Dev, u8Fn, 0x02);
}

inline bool Is_Present(u8 u8Bus, u8 u8Dev, u8 u8Fn) {
    return Vendor_Id(u8Bus, u8Dev, u8Fn) != 0xFFFF;
}

} // namespace animus::pci
