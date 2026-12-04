// SPDX-License-Identifier: MIT
//
// optional instruction decoder: a conservative x86-64
// length/mnemonic decoder for the debugger surface.
//
// the fork links Zydis for length + rendering. this is not a Zydis
// replacement - it does the legacy one-byte map, the 0F two-byte map and
// the 0F38/0F3A three-byte maps, and it flat-out rejects VEX/EVEX and any
// slot whose operand shape it doesn't know. rejecting is the whole safety
// point: a decoder that guesses a wrong length corrupts anything that uses
// it to skip instructions, so unknown encodings return bValid = false
// instead of a plausible-looking lie.
//
// pure: bytes in, fields out, no alloc, no guest access, no globals. the
// IOCTL/CLI layer feeds it bytes; a later pass could add a guest-VA fetch
// through the existing GVA translator.

#pragma once

#include "../../shared/types.hpp"

namespace animus::disasm {

constexpr u32 ANIMUS_INSN_MAX_BYTES = 15;
constexpr u32 ANIMUS_INSN_MNEMONIC  = 16;

struct InsnInfo {
    bool bValid         = false;
    bool bHasModRm      = false;
    bool bRelative      = false;
    bool bRexW          = false;
    bool bOperand16     = false;
    bool bAddress32     = false;
    bool bLock          = false;
    bool bRep           = false;   // F2 or F3 seen
    bool bRepne         = false;   // F2 specifically (last REP prefix)
    bool bMnemonicKnown = false;   // false = length known, opcode not named
    u8   u8Length    = 0;
    u8   u8OpcodeMap = 0;   // 0 = one-byte, 1 = 0F, 2 = 0F38, 3 = 0F3A
    u8   u8Opcode    = 0;
    u8   u8ModRm     = 0;
    u8   u8Rex       = 0;
    u64  u64Rel      = 0;   // sign-extended immediate for REL8/REL32
    char aMnemonic[ANIMUS_INSN_MNEMONIC] = {};
};

// Decode up to ANIMUS_INSN_MAX_BYTES from pBytes. u32Count may be smaller
// (truncated buffer); a decode that needs bytes past u32Count fails.
InsnInfo Decode(const u8* pBytes, u32 u32Count);

} // namespace animus::disasm
