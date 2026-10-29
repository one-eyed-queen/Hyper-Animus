// SPDX-License-Identifier: MIT
#include "insn.hpp"

namespace animus::disasm {

namespace {

// Operand-shape flags. One descriptor describes how many bytes an opcode
// consumes after the opcode byte; the decode refuses anything whose shape it
// cannot account for byte-for-byte.
constexpr u32 OPF_INVALID      = 0x00000001;
constexpr u32 OPF_MODRM        = 0x00000002;
constexpr u32 OPF_IMM8         = 0x00000004;
constexpr u32 OPF_IMM16        = 0x00000008;
constexpr u32 OPF_IMM_Z        = 0x00000010;  // 2 if operand-size 16, else 4
constexpr u32 OPF_IMM_V        = 0x00000020;  // 8 with REX.W, else 2 / 4
constexpr u32 OPF_MOFFS        = 0x00000040;  // 8-byte address, 4 with 0x67
constexpr u32 OPF_REL8         = 0x00000080;
constexpr u32 OPF_REL32        = 0x00000100;
constexpr u32 OPF_GROUP3       = 0x00000200;  // F6/F7: TEST has the immediate
constexpr u32 OPF_ENTER        = 0x00000400;  // imm16 + imm8
constexpr u32 OPF_REG0         = 0x00000800;  // ModRM.reg must be 0
constexpr u32 OPF_ALU_GROUP    = 0x00001000;  // 80/81/83 reg selects the ALU op
constexpr u32 OPF_SHIFT_GROUP  = 0x00002000;  // C0/C1/D0-D3 reg selects the shift
constexpr u32 OPF_FE_GROUP     = 0x00004000;  // FE: INC/DEC
constexpr u32 OPF_FF_GROUP     = 0x00008000;  // FF: INC/DEC/CALL/JMP/PUSH
constexpr u32 OPF_GROUP6       = 0x00010000;  // 0F 00: SLDT/STR/LLDT/LTR/VERR/VERW
constexpr u32 OPF_GROUP8       = 0x00020000;  // 0F BA: BT/BTS/BTR/BTC
constexpr u32 OPF_GROUP12      = 0x00040000;  // 0F 71/72: packed shifts
constexpr u32 OPF_GROUP14      = 0x00080000;  // 0F 73: packed shifts / shift-by-bytes
constexpr u32 OPF_3DNOW        = 0x00100000;  // 0F 0F: ModRM + imm8 selector
constexpr u32 OPF_MOD3         = 0x00200000;  // ModRM.mod must be 3 (CR/DR moves)

struct OpDesc {
    const char* szMnemonic;
    u32         u32Flags;
};

const char* const g_apszCcSuffix[16] = {
    "O", "NO", "B", "AE", "E", "NE", "BE", "A",
    "S", "NS", "P", "NP", "L", "GE", "LE", "G",
};

void Set_Mnemonic(InsnInfo& rInfo, const char* szMnemonic) {
    u32 i = 0;
    if (szMnemonic != nullptr) {
        while (i + 1 < ANIMUS_INSN_MNEMONIC && szMnemonic[i] != '\0') {
            rInfo.aMnemonic[i] = szMnemonic[i];
            ++i;
        }
        rInfo.bMnemonicKnown = true;
    }
    rInfo.aMnemonic[i] = '\0';
}

void Set_Cc_Mnemonic(InsnInfo& rInfo, const char* szPrefix, u32 u32Cc) {
    char aName[ANIMUS_INSN_MNEMONIC] = {};
    u32 u32Pos = 0;

    for (const char* p = szPrefix;
         *p != '\0' && u32Pos + 1 < ANIMUS_INSN_MNEMONIC; ++p)
        aName[u32Pos++] = *p;
    for (const char* p = g_apszCcSuffix[u32Cc & 0xFu];
         *p != '\0' && u32Pos + 1 < ANIMUS_INSN_MNEMONIC; ++p)
        aName[u32Pos++] = *p;
    aName[u32Pos] = '\0';

    Set_Mnemonic(rInfo, aName);
}

// One-byte opcode map (64-bit mode). Prefix bytes never reach this table
// (they are consumed by the prefix loop and are listed as INVALID so that a
// hole in the table can never decode as a zero-operand instruction).
const OpDesc g_aOneByte[256] = {
    /* 00 */ { "ADD", OPF_MODRM },
    /* 01 */ { "ADD", OPF_MODRM },
    /* 02 */ { "ADD", OPF_MODRM },
    /* 03 */ { "ADD", OPF_MODRM },
    /* 04 */ { "ADD", OPF_IMM8 },
    /* 05 */ { "ADD", OPF_IMM_Z },
    /* 06 */ { nullptr, OPF_INVALID },   // PUSH ES (invalid in 64-bit)
    /* 07 */ { nullptr, OPF_INVALID },   // POP ES
    /* 08 */ { "OR", OPF_MODRM },
    /* 09 */ { "OR", OPF_MODRM },
    /* 0A */ { "OR", OPF_MODRM },
    /* 0B */ { "OR", OPF_MODRM },
    /* 0C */ { "OR", OPF_IMM8 },
    /* 0D */ { "OR", OPF_IMM_Z },
    /* 0E */ { nullptr, OPF_INVALID },   // PUSH CS
    /* 0F */ { nullptr, OPF_INVALID },   // two-byte escape (handled above)
    /* 10 */ { "ADC", OPF_MODRM },
    /* 11 */ { "ADC", OPF_MODRM },
    /* 12 */ { "ADC", OPF_MODRM },
    /* 13 */ { "ADC", OPF_MODRM },
    /* 14 */ { "ADC", OPF_IMM8 },
    /* 15 */ { "ADC", OPF_IMM_Z },
    /* 16 */ { nullptr, OPF_INVALID },   // PUSH SS
    /* 17 */ { nullptr, OPF_INVALID },   // POP SS
    /* 18 */ { "SBB", OPF_MODRM },
    /* 19 */ { "SBB", OPF_MODRM },
    /* 1A */ { "SBB", OPF_MODRM },
    /* 1B */ { "SBB", OPF_MODRM },
    /* 1C */ { "SBB", OPF_IMM8 },
    /* 1D */ { "SBB", OPF_IMM_Z },
    /* 1E */ { nullptr, OPF_INVALID },   // PUSH DS
    /* 1F */ { nullptr, OPF_INVALID },   // POP DS
    /* 20 */ { "AND", OPF_MODRM },
    /* 21 */ { "AND", OPF_MODRM },
    /* 22 */ { "AND", OPF_MODRM },
    /* 23 */ { "AND", OPF_MODRM },
    /* 24 */ { "AND", OPF_IMM8 },
    /* 25 */ { "AND", OPF_IMM_Z },
    /* 26 */ { nullptr, OPF_INVALID },   // ES segment override
    /* 27 */ { nullptr, OPF_INVALID },   // DAA
    /* 28 */ { "SUB", OPF_MODRM },
    /* 29 */ { "SUB", OPF_MODRM },
    /* 2A */ { "SUB", OPF_MODRM },
    /* 2B */ { "SUB", OPF_MODRM },
    /* 2C */ { "SUB", OPF_IMM8 },
    /* 2D */ { "SUB", OPF_IMM_Z },
    /* 2E */ { nullptr, OPF_INVALID },   // CS segment override
    /* 2F */ { nullptr, OPF_INVALID },   // DAS
    /* 30 */ { "XOR", OPF_MODRM },
    /* 31 */ { "XOR", OPF_MODRM },
    /* 32 */ { "XOR", OPF_MODRM },
    /* 33 */ { "XOR", OPF_MODRM },
    /* 34 */ { "XOR", OPF_IMM8 },
    /* 35 */ { "XOR", OPF_IMM_Z },
    /* 36 */ { nullptr, OPF_INVALID },   // SS segment override
    /* 37 */ { nullptr, OPF_INVALID },   // AAA
    /* 38 */ { "CMP", OPF_MODRM },
    /* 39 */ { "CMP", OPF_MODRM },
    /* 3A */ { "CMP", OPF_MODRM },
    /* 3B */ { "CMP", OPF_MODRM },
    /* 3C */ { "CMP", OPF_IMM8 },
    /* 3D */ { "CMP", OPF_IMM_Z },
    /* 3E */ { nullptr, OPF_INVALID },   // DS segment override
    /* 3F */ { nullptr, OPF_INVALID },   // AAS
    /* 40 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 41 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 42 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 43 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 44 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 45 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 46 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 47 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 48 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 49 */ { nullptr, OPF_INVALID },   // REX prefix
    /* 4A */ { nullptr, OPF_INVALID },   // REX prefix
    /* 4B */ { nullptr, OPF_INVALID },   // REX prefix
    /* 4C */ { nullptr, OPF_INVALID },   // REX prefix
    /* 4D */ { nullptr, OPF_INVALID },   // REX prefix
    /* 4E */ { nullptr, OPF_INVALID },   // REX prefix
    /* 4F */ { nullptr, OPF_INVALID },   // REX prefix
    /* 50 */ { "PUSH", 0 },
    /* 51 */ { "PUSH", 0 },
    /* 52 */ { "PUSH", 0 },
    /* 53 */ { "PUSH", 0 },
    /* 54 */ { "PUSH", 0 },
    /* 55 */ { "PUSH", 0 },
    /* 56 */ { "PUSH", 0 },
    /* 57 */ { "PUSH", 0 },
    /* 58 */ { "POP", 0 },
    /* 59 */ { "POP", 0 },
    /* 5A */ { "POP", 0 },
    /* 5B */ { "POP", 0 },
    /* 5C */ { "POP", 0 },
    /* 5D */ { "POP", 0 },
    /* 5E */ { "POP", 0 },
    /* 5F */ { "POP", 0 },
    /* 60 */ { nullptr, OPF_INVALID },   // PUSHA
    /* 61 */ { nullptr, OPF_INVALID },   // POPA
    /* 62 */ { nullptr, OPF_INVALID },   // BOUND / EVEX (rejected)
    /* 63 */ { "MOVSXD", OPF_MODRM },
    /* 64 */ { nullptr, OPF_INVALID },   // FS segment override
    /* 65 */ { nullptr, OPF_INVALID },   // GS segment override
    /* 66 */ { nullptr, OPF_INVALID },   // operand-size override
    /* 67 */ { nullptr, OPF_INVALID },   // address-size override
    /* 68 */ { "PUSH", OPF_IMM_Z },
    /* 69 */ { "IMUL", OPF_MODRM | OPF_IMM_Z },
    /* 6A */ { "PUSH", OPF_IMM8 },
    /* 6B */ { "IMUL", OPF_MODRM | OPF_IMM8 },
    /* 6C */ { "INSB", 0 },
    /* 6D */ { "INSD", 0 },
    /* 6E */ { "OUTSB", 0 },
    /* 6F */ { "OUTSD", 0 },
    /* 70 */ { "J", OPF_REL8 },
    /* 71 */ { "J", OPF_REL8 },
    /* 72 */ { "J", OPF_REL8 },
    /* 73 */ { "J", OPF_REL8 },
    /* 74 */ { "J", OPF_REL8 },
    /* 75 */ { "J", OPF_REL8 },
    /* 76 */ { "J", OPF_REL8 },
    /* 77 */ { "J", OPF_REL8 },
    /* 78 */ { "J", OPF_REL8 },
    /* 79 */ { "J", OPF_REL8 },
    /* 7A */ { "J", OPF_REL8 },
    /* 7B */ { "J", OPF_REL8 },
    /* 7C */ { "J", OPF_REL8 },
    /* 7D */ { "J", OPF_REL8 },
    /* 7E */ { "J", OPF_REL8 },
    /* 7F */ { "J", OPF_REL8 },
    /* 80 */ { "ALU", OPF_MODRM | OPF_IMM8 | OPF_ALU_GROUP },
    /* 81 */ { "ALU", OPF_MODRM | OPF_IMM_Z | OPF_ALU_GROUP },
    /* 82 */ { nullptr, OPF_INVALID },   // 64-bit alias of 0x80
    /* 83 */ { "ALU", OPF_MODRM | OPF_IMM8 | OPF_ALU_GROUP },
    /* 84 */ { "TEST", OPF_MODRM },
    /* 85 */ { "TEST", OPF_MODRM },
    /* 86 */ { "XCHG", OPF_MODRM },
    /* 87 */ { "XCHG", OPF_MODRM },
    /* 88 */ { "MOV", OPF_MODRM },
    /* 89 */ { "MOV", OPF_MODRM },
    /* 8A */ { "MOV", OPF_MODRM },
    /* 8B */ { "MOV", OPF_MODRM },
    /* 8C */ { "MOV", OPF_MODRM },
    /* 8D */ { "LEA", OPF_MODRM },
    /* 8E */ { "MOV", OPF_MODRM },
    /* 8F */ { "POP", OPF_MODRM | OPF_REG0 },
    /* 90 */ { "NOP", 0 },
    /* 91 */ { "XCHG", 0 },
    /* 92 */ { "XCHG", 0 },
    /* 93 */ { "XCHG", 0 },
    /* 94 */ { "XCHG", 0 },
    /* 95 */ { "XCHG", 0 },
    /* 96 */ { "XCHG", 0 },
    /* 97 */ { "XCHG", 0 },
    /* 98 */ { "CWDE", 0 },
    /* 99 */ { "CDQ", 0 },
    /* 9A */ { nullptr, OPF_INVALID },   // CALLF immed (invalid in 64-bit)
    /* 9B */ { "FWAIT", 0 },
    /* 9C */ { "PUSHF", 0 },
    /* 9D */ { "POPF", 0 },
    /* 9E */ { "SAHF", 0 },
    /* 9F */ { "LAHF", 0 },
    /* A0 */ { "MOV", OPF_MOFFS },
    /* A1 */ { "MOV", OPF_MOFFS },
    /* A2 */ { "MOV", OPF_MOFFS },
    /* A3 */ { "MOV", OPF_MOFFS },
    /* A4 */ { "MOVSB", 0 },
    /* A5 */ { "MOVSD", 0 },
    /* A6 */ { "CMPSB", 0 },
    /* A7 */ { "CMPSD", 0 },
    /* A8 */ { "TEST", OPF_IMM8 },
    /* A9 */ { "TEST", OPF_IMM_Z },
    /* AA */ { "STOSB", 0 },
    /* AB */ { "STOSD", 0 },
    /* AC */ { "LODSB", 0 },
    /* AD */ { "LODSD", 0 },
    /* AE */ { "SCASB", 0 },
    /* AF */ { "SCASD", 0 },
    /* B0 */ { "MOV", OPF_IMM8 },
    /* B1 */ { "MOV", OPF_IMM8 },
    /* B2 */ { "MOV", OPF_IMM8 },
    /* B3 */ { "MOV", OPF_IMM8 },
    /* B4 */ { "MOV", OPF_IMM8 },
    /* B5 */ { "MOV", OPF_IMM8 },
    /* B6 */ { "MOV", OPF_IMM8 },
    /* B7 */ { "MOV", OPF_IMM8 },
    /* B8 */ { "MOV", OPF_IMM_V },
    /* B9 */ { "MOV", OPF_IMM_V },
    /* BA */ { "MOV", OPF_IMM_V },
    /* BB */ { "MOV", OPF_IMM_V },
    /* BC */ { "MOV", OPF_IMM_V },
    /* BD */ { "MOV", OPF_IMM_V },
    /* BE */ { "MOV", OPF_IMM_V },
    /* BF */ { "MOV", OPF_IMM_V },
    /* C0 */ { "SHIFT", OPF_MODRM | OPF_IMM8 | OPF_SHIFT_GROUP },
    /* C1 */ { "SHIFT", OPF_MODRM | OPF_IMM8 | OPF_SHIFT_GROUP },
    /* C2 */ { "RET", OPF_IMM16 },
    /* C3 */ { "RET", 0 },
    /* C4 */ { nullptr, OPF_INVALID },   // VEX3 (rejected)
    /* C5 */ { nullptr, OPF_INVALID },   // VEX2 (rejected)
    /* C6 */ { "MOV", OPF_MODRM | OPF_IMM8 | OPF_REG0 },
    /* C7 */ { "MOV", OPF_MODRM | OPF_IMM_Z | OPF_REG0 },
    /* C8 */ { "ENTER", OPF_ENTER },
    /* C9 */ { "LEAVE", 0 },
    /* CA */ { "RETF", OPF_IMM16 },
    /* CB */ { "RETF", 0 },
    /* CC */ { "INT3", 0 },
    /* CD */ { "INT", OPF_IMM8 },
    /* CE */ { nullptr, OPF_INVALID },   // INTO
    /* CF */ { "IRETD", 0 },
    /* D0 */ { "SHIFT", OPF_MODRM | OPF_SHIFT_GROUP },
    /* D1 */ { "SHIFT", OPF_MODRM | OPF_SHIFT_GROUP },
    /* D2 */ { "SHIFT", OPF_MODRM | OPF_SHIFT_GROUP },
    /* D3 */ { "SHIFT", OPF_MODRM | OPF_SHIFT_GROUP },
    /* D4 */ { nullptr, OPF_INVALID },   // AAM
    /* D5 */ { nullptr, OPF_INVALID },   // AAD
    /* D6 */ { nullptr, OPF_INVALID },   // SALC (undocumented)
    /* D7 */ { "XLAT", 0 },
    /* D8 */ { "ESC", OPF_MODRM },
    /* D9 */ { "ESC", OPF_MODRM },
    /* DA */ { "ESC", OPF_MODRM },
    /* DB */ { "ESC", OPF_MODRM },
    /* DC */ { "ESC", OPF_MODRM },
    /* DD */ { "ESC", OPF_MODRM },
    /* DE */ { "ESC", OPF_MODRM },
    /* DF */ { "ESC", OPF_MODRM },
    /* E0 */ { "LOOPNE", OPF_REL8 },
    /* E1 */ { "LOOPE", OPF_REL8 },
    /* E2 */ { "LOOP", OPF_REL8 },
    /* E3 */ { "JRCXZ", OPF_REL8 },
    /* E4 */ { "IN", OPF_IMM8 },
    /* E5 */ { "IN", OPF_IMM8 },
    /* E6 */ { "OUT", OPF_IMM8 },
    /* E7 */ { "OUT", OPF_IMM8 },
    /* E8 */ { "CALL", OPF_REL32 },
    /* E9 */ { "JMP", OPF_REL32 },
    /* EA */ { nullptr, OPF_INVALID },   // JMPF immed (invalid in 64-bit)
    /* EB */ { "JMP", OPF_REL8 },
    /* EC */ { "IN", 0 },
    /* ED */ { "IN", 0 },
    /* EE */ { "OUT", 0 },
    /* EF */ { "OUT", 0 },
    /* F0 */ { nullptr, OPF_INVALID },   // LOCK prefix
    /* F1 */ { "INT1", 0 },
    /* F2 */ { nullptr, OPF_INVALID },   // REPNE prefix
    /* F3 */ { nullptr, OPF_INVALID },   // REP prefix
    /* F4 */ { "HLT", 0 },
    /* F5 */ { "CMC", 0 },
    /* F6 */ { nullptr, OPF_MODRM | OPF_GROUP3 },
    /* F7 */ { nullptr, OPF_MODRM | OPF_GROUP3 },
    /* F8 */ { "CLC", 0 },
    /* F9 */ { "STC", 0 },
    /* FA */ { "CLI", 0 },
    /* FB */ { "STI", 0 },
    /* FC */ { "CLD", 0 },
    /* FD */ { "STD", 0 },
    /* FE */ { nullptr, OPF_MODRM | OPF_FE_GROUP },
    /* FF */ { nullptr, OPF_MODRM | OPF_FF_GROUP },
};

// Two-byte opcode map (0F xx).
const OpDesc g_aZeroF[256] = {
    /* 00 */ { nullptr, OPF_MODRM | OPF_GROUP6 },
    /* 01 */ { "SYS", OPF_MODRM },
    /* 02 */ { "LAR", OPF_MODRM },
    /* 03 */ { "LSL", OPF_MODRM },
    /* 04 */ { nullptr, OPF_INVALID },
    /* 05 */ { "SYSCALL", 0 },
    /* 06 */ { "CLTS", 0 },
    /* 07 */ { "SYSRET", 0 },
    /* 08 */ { "INVD", 0 },
    /* 09 */ { "WBINVD", 0 },
    /* 0A */ { nullptr, OPF_INVALID },
    /* 0B */ { "UD2", 0 },
    /* 0C */ { nullptr, OPF_INVALID },
    /* 0D */ { "PREFETCH", OPF_MODRM },
    /* 0E */ { "FEMMS", 0 },
    /* 0F */ { "3DNOW", OPF_MODRM | OPF_3DNOW },
    /* 10 */ { "MOVUPS", OPF_MODRM },
    /* 11 */ { "MOVUPS", OPF_MODRM },
    /* 12 */ { "MOVLPS", OPF_MODRM },
    /* 13 */ { "MOVLPS", OPF_MODRM },
    /* 14 */ { "UNPCKLPS", OPF_MODRM },
    /* 15 */ { "UNPCKHPS", OPF_MODRM },
    /* 16 */ { "MOVHPS", OPF_MODRM },
    /* 17 */ { "MOVHPS", OPF_MODRM },
    /* 18 */ { "PREFETCH", OPF_MODRM },
    /* 19 */ { "NOP", OPF_MODRM },
    /* 1A */ { "NOP", OPF_MODRM },
    /* 1B */ { "NOP", OPF_MODRM },
    /* 1C */ { "NOP", OPF_MODRM },
    /* 1D */ { "NOP", OPF_MODRM },
    /* 1E */ { "NOP", OPF_MODRM },
    /* 1F */ { "NOP", OPF_MODRM },
    /* 20 */ { "MOV", OPF_MODRM | OPF_MOD3 },
    /* 21 */ { "MOV", OPF_MODRM | OPF_MOD3 },
    /* 22 */ { "MOV", OPF_MODRM | OPF_MOD3 },
    /* 23 */ { "MOV", OPF_MODRM | OPF_MOD3 },
    /* 24 */ { nullptr, OPF_INVALID },
    /* 25 */ { nullptr, OPF_INVALID },
    /* 26 */ { nullptr, OPF_INVALID },
    /* 27 */ { nullptr, OPF_INVALID },
    /* 28 */ { "MOVAPS", OPF_MODRM },
    /* 29 */ { "MOVAPS", OPF_MODRM },
    /* 2A */ { "CVTPI2PS", OPF_MODRM },
    /* 2B */ { "MOVNTPS", OPF_MODRM },
    /* 2C */ { "CVTTPS2PI", OPF_MODRM },
    /* 2D */ { "CVTPS2PI", OPF_MODRM },
    /* 2E */ { "UCOMISS", OPF_MODRM },
    /* 2F */ { "COMISS", OPF_MODRM },
    /* 30 */ { "WRMSR", 0 },
    /* 31 */ { "RDTSC", 0 },
    /* 32 */ { "RDMSR", 0 },
    /* 33 */ { "RDPMC", 0 },
    /* 34 */ { "SYSENTER", 0 },
    /* 35 */ { "SYSEXIT", 0 },
    /* 36 */ { nullptr, OPF_INVALID },
    /* 37 */ { "GETSEC", 0 },
    /* 38 */ { nullptr, OPF_INVALID },   // 0F 38 escape (handled above)
    /* 39 */ { nullptr, OPF_INVALID },
    /* 3A */ { nullptr, OPF_INVALID },   // 0F 3A escape (handled above)
    /* 3B */ { nullptr, OPF_INVALID },
    /* 3C */ { nullptr, OPF_INVALID },
    /* 3D */ { nullptr, OPF_INVALID },
    /* 3E */ { nullptr, OPF_INVALID },
    /* 3F */ { nullptr, OPF_INVALID },
    /* 40 */ { "CMOV", OPF_MODRM },
    /* 41 */ { "CMOV", OPF_MODRM },
    /* 42 */ { "CMOV", OPF_MODRM },
    /* 43 */ { "CMOV", OPF_MODRM },
    /* 44 */ { "CMOV", OPF_MODRM },
    /* 45 */ { "CMOV", OPF_MODRM },
    /* 46 */ { "CMOV", OPF_MODRM },
    /* 47 */ { "CMOV", OPF_MODRM },
    /* 48 */ { "CMOV", OPF_MODRM },
    /* 49 */ { "CMOV", OPF_MODRM },
    /* 4A */ { "CMOV", OPF_MODRM },
    /* 4B */ { "CMOV", OPF_MODRM },
    /* 4C */ { "CMOV", OPF_MODRM },
    /* 4D */ { "CMOV", OPF_MODRM },
    /* 4E */ { "CMOV", OPF_MODRM },
    /* 4F */ { "CMOV", OPF_MODRM },
    /* 50 */ { "MOVMSKPS", OPF_MODRM },
    /* 51 */ { "SQRTPS", OPF_MODRM },
    /* 52 */ { "RSQRTPS", OPF_MODRM },
    /* 53 */ { "RCPPS", OPF_MODRM },
    /* 54 */ { "ANDPS", OPF_MODRM },
    /* 55 */ { "ANDNPS", OPF_MODRM },
    /* 56 */ { "ORPS", OPF_MODRM },
    /* 57 */ { "XORPS", OPF_MODRM },
    /* 58 */ { "ADDPS", OPF_MODRM },
    /* 59 */ { "MULPS", OPF_MODRM },
    /* 5A */ { "CVTPS2PD", OPF_MODRM },
    /* 5B */ { "CVTDQ2PS", OPF_MODRM },
    /* 5C */ { "SUBPS", OPF_MODRM },
    /* 5D */ { "MINPS", OPF_MODRM },
    /* 5E */ { "DIVPS", OPF_MODRM },
    /* 5F */ { "MAXPS", OPF_MODRM },
    /* 60 */ { "PUNPCKLBW", OPF_MODRM },
    /* 61 */ { "PUNPCKLWD", OPF_MODRM },
    /* 62 */ { "PUNPCKLDQ", OPF_MODRM },
    /* 63 */ { "PACKSSWB", OPF_MODRM },
    /* 64 */ { "PCMPGTB", OPF_MODRM },
    /* 65 */ { "PCMPGTW", OPF_MODRM },
    /* 66 */ { "PCMPGTD", OPF_MODRM },
    /* 67 */ { "PACKUSWB", OPF_MODRM },
    /* 68 */ { "PUNPCKHBW", OPF_MODRM },
    /* 69 */ { "PUNPCKHWD", OPF_MODRM },
    /* 6A */ { "PUNPCKHDQ", OPF_MODRM },
    /* 6B */ { "PACKSSDW", OPF_MODRM },
    /* 6C */ { "PUNPCKLQDQ", OPF_MODRM },
    /* 6D */ { "PUNPCKHQDQ", OPF_MODRM },
    /* 6E */ { "MOVD", OPF_MODRM },
    /* 6F */ { "MOVQ", OPF_MODRM },
    /* 70 */ { "PSHUF", OPF_MODRM | OPF_IMM8 },
    /* 71 */ { "PSHIFT", OPF_MODRM | OPF_IMM8 | OPF_GROUP12 },
    /* 72 */ { "PSHIFT", OPF_MODRM | OPF_IMM8 | OPF_GROUP12 },
    /* 73 */ { "PSHIFT", OPF_MODRM | OPF_IMM8 | OPF_GROUP14 },
    /* 74 */ { "PCMPEQB", OPF_MODRM },
    /* 75 */ { "PCMPEQW", OPF_MODRM },
    /* 76 */ { "PCMPEQD", OPF_MODRM },
    /* 77 */ { "EMMS", 0 },
    /* 78 */ { "VMREAD", OPF_MODRM },
    /* 79 */ { "VMWRITE", OPF_MODRM },
    /* 7A */ { nullptr, OPF_INVALID },
    /* 7B */ { nullptr, OPF_INVALID },
    /* 7C */ { "HADDPD", OPF_MODRM },
    /* 7D */ { "HSUBPD", OPF_MODRM },
    /* 7E */ { "MOVD", OPF_MODRM },
    /* 7F */ { "MOVQ", OPF_MODRM },
    /* 80 */ { "J", OPF_REL32 },
    /* 81 */ { "J", OPF_REL32 },
    /* 82 */ { "J", OPF_REL32 },
    /* 83 */ { "J", OPF_REL32 },
    /* 84 */ { "J", OPF_REL32 },
    /* 85 */ { "J", OPF_REL32 },
    /* 86 */ { "J", OPF_REL32 },
    /* 87 */ { "J", OPF_REL32 },
    /* 88 */ { "J", OPF_REL32 },
    /* 89 */ { "J", OPF_REL32 },
    /* 8A */ { "J", OPF_REL32 },
    /* 8B */ { "J", OPF_REL32 },
    /* 8C */ { "J", OPF_REL32 },
    /* 8D */ { "J", OPF_REL32 },
    /* 8E */ { "J", OPF_REL32 },
    /* 8F */ { "J", OPF_REL32 },
    /* 90 */ { "SET", OPF_MODRM },
    /* 91 */ { "SET", OPF_MODRM },
    /* 92 */ { "SET", OPF_MODRM },
    /* 93 */ { "SET", OPF_MODRM },
    /* 94 */ { "SET", OPF_MODRM },
    /* 95 */ { "SET", OPF_MODRM },
    /* 96 */ { "SET", OPF_MODRM },
    /* 97 */ { "SET", OPF_MODRM },
    /* 98 */ { "SET", OPF_MODRM },
    /* 99 */ { "SET", OPF_MODRM },
    /* 9A */ { "SET", OPF_MODRM },
    /* 9B */ { "SET", OPF_MODRM },
    /* 9C */ { "SET", OPF_MODRM },
    /* 9D */ { "SET", OPF_MODRM },
    /* 9E */ { "SET", OPF_MODRM },
    /* 9F */ { "SET", OPF_MODRM },
    /* A0 */ { "PUSH", 0 },
    /* A1 */ { "POP", 0 },
    /* A2 */ { "CPUID", 0 },
    /* A3 */ { "BT", OPF_MODRM },
    /* A4 */ { "SHLD", OPF_MODRM | OPF_IMM8 },
    /* A5 */ { "SHLD", OPF_MODRM },
    /* A6 */ { nullptr, OPF_INVALID },
    /* A7 */ { nullptr, OPF_INVALID },
    /* A8 */ { "PUSH", 0 },
    /* A9 */ { "POP", 0 },
    /* AA */ { "RSM", 0 },
    /* AB */ { "BTS", OPF_MODRM },
    /* AC */ { "SHRD", OPF_MODRM | OPF_IMM8 },
    /* AD */ { "SHRD", OPF_MODRM },
    /* AE */ { "0FAE", OPF_MODRM },
    /* AF */ { "IMUL", OPF_MODRM },
    /* B0 */ { "CMPXCHG", OPF_MODRM },
    /* B1 */ { "CMPXCHG", OPF_MODRM },
    /* B2 */ { "LSS", OPF_MODRM },
    /* B3 */ { "BTR", OPF_MODRM },
    /* B4 */ { "LFS", OPF_MODRM },
    /* B5 */ { "LGS", OPF_MODRM },
    /* B6 */ { "MOVZX", OPF_MODRM },
    /* B7 */ { "MOVZX", OPF_MODRM },
    /* B8 */ { "POPCNT", OPF_MODRM },
    /* B9 */ { nullptr, OPF_INVALID },   // UD1 (undefined instruction)
    /* BA */ { "GROUP8", OPF_MODRM | OPF_IMM8 | OPF_GROUP8 },
    /* BB */ { "BTC", OPF_MODRM },
    /* BC */ { "BSF", OPF_MODRM },
    /* BD */ { "BSR", OPF_MODRM },
    /* BE */ { "MOVSX", OPF_MODRM },
    /* BF */ { "MOVSX", OPF_MODRM },
    /* C0 */ { "XADD", OPF_MODRM },
    /* C1 */ { "XADD", OPF_MODRM },
    /* C2 */ { "CMPPS", OPF_MODRM | OPF_IMM8 },
    /* C3 */ { "MOVNTI", OPF_MODRM },
    /* C4 */ { "PINSRW", OPF_MODRM | OPF_IMM8 },
    /* C5 */ { "PEXTRW", OPF_MODRM | OPF_IMM8 },
    /* C6 */ { "SHUFPS", OPF_MODRM | OPF_IMM8 },
    /* C7 */ { "0FC7", OPF_MODRM },
    /* C8 */ { "BSWAP", 0 },
    /* C9 */ { "BSWAP", 0 },
    /* CA */ { "BSWAP", 0 },
    /* CB */ { "BSWAP", 0 },
    /* CC */ { "BSWAP", 0 },
    /* CD */ { "BSWAP", 0 },
    /* CE */ { "BSWAP", 0 },
    /* CF */ { "BSWAP", 0 },
    /* D0 */ { "ADDSUBPD", OPF_MODRM },
    /* D1 */ { "PSRLW", OPF_MODRM },
    /* D2 */ { "PSRLD", OPF_MODRM },
    /* D3 */ { "PSRLQ", OPF_MODRM },
    /* D4 */ { "PADDQ", OPF_MODRM },
    /* D5 */ { "PMULLW", OPF_MODRM },
    /* D6 */ { "MOVQ", OPF_MODRM },
    /* D7 */ { "PMOVMSKB", OPF_MODRM },
    /* D8 */ { "PSUBUSB", OPF_MODRM },
    /* D9 */ { "PSUBUSW", OPF_MODRM },
    /* DA */ { "PMINUB", OPF_MODRM },
    /* DB */ { "PAND", OPF_MODRM },
    /* DC */ { "PADDUSB", OPF_MODRM },
    /* DD */ { "PADDUSW", OPF_MODRM },
    /* DE */ { "PMAXUB", OPF_MODRM },
    /* DF */ { "PANDN", OPF_MODRM },
    /* E0 */ { "PAVGB", OPF_MODRM },
    /* E1 */ { "PSRAW", OPF_MODRM },
    /* E2 */ { "PSRAD", OPF_MODRM },
    /* E3 */ { "PAVGW", OPF_MODRM },
    /* E4 */ { "PMULHUW", OPF_MODRM },
    /* E5 */ { "PMULHW", OPF_MODRM },
    /* E6 */ { "CVTPD2DQ", OPF_MODRM },
    /* E7 */ { "MOVNTDQ", OPF_MODRM },
    /* E8 */ { "PSUBSB", OPF_MODRM },
    /* E9 */ { "PSUBSW", OPF_MODRM },
    /* EA */ { "PMINSW", OPF_MODRM },
    /* EB */ { "POR", OPF_MODRM },
    /* EC */ { "PADDSB", OPF_MODRM },
    /* ED */ { "PADDSW", OPF_MODRM },
    /* EE */ { "PMAXSW", OPF_MODRM },
    /* EF */ { "PXOR", OPF_MODRM },
    /* F0 */ { "LDDQU", OPF_MODRM },
    /* F1 */ { "PSLLW", OPF_MODRM },
    /* F2 */ { "PSLLD", OPF_MODRM },
    /* F3 */ { "PSLLQ", OPF_MODRM },
    /* F4 */ { "PMULUDQ", OPF_MODRM },
    /* F5 */ { "PMADDWD", OPF_MODRM },
    /* F6 */ { "PSADBW", OPF_MODRM },
    /* F7 */ { "MASKMOVQ", OPF_MODRM },
    /* F8 */ { "PSUBB", OPF_MODRM },
    /* F9 */ { "PSUBW", OPF_MODRM },
    /* FA */ { "PSUBD", OPF_MODRM },
    /* FB */ { "PSUBQ", OPF_MODRM },
    /* FC */ { "PADDB", OPF_MODRM },
    /* FD */ { "PADDW", OPF_MODRM },
    /* FE */ { "PADDD", OPF_MODRM },
    /* FF */ { nullptr, OPF_INVALID },   // UD0 (undefined instruction)
};

// Three-byte maps. Every defined 0F 38 opcode takes a ModRM and no immediate;
// every defined 0F 3A opcode takes a ModRM plus one imm8. The operand shape is
// uniform, so the length is trustworthy even for slots this decoder does not
// name (bMnemonicKnown stays false there).
const OpDesc g_oMap38 = { nullptr, OPF_MODRM };
const OpDesc g_oMap3A = { nullptr, OPF_MODRM | OPF_IMM8 };

// Resolve opcode groups whose meaning lives in ModRM.reg, and the condition-
// code families whose mnemonic is opcode-derived. Returns false when the reg
// field names an undefined slot (the caller then rejects the encoding).
bool Refine_Group(InsnInfo& rInfo, u32 u32Flags, u8 u8Map, u8 u8Opcode,
                  u8 u8ModRm) {
    const u8 u8Reg = static_cast<u8>((u8ModRm >> 3) & 7u);

    if ((u32Flags & OPF_REG0) != 0 && u8Reg != 0)
        return false;

    if ((u32Flags & OPF_ALU_GROUP) != 0) {
        static const char* const apszAlu[8] = {
            "ADD", "OR", "ADC", "SBB", "AND", "SUB", "XOR", "CMP"
        };
        Set_Mnemonic(rInfo, apszAlu[u8Reg]);
    }

    if ((u32Flags & OPF_SHIFT_GROUP) != 0) {
        static const char* const apszShift[8] = {
            "ROL", "ROR", "RCL", "RCR", "SHL", "SHR", "SAL", "SAR"
        };
        Set_Mnemonic(rInfo, apszShift[u8Reg]);
    }

    if ((u32Flags & OPF_FE_GROUP) != 0) {
        if (u8Reg > 1)
            return false;
        Set_Mnemonic(rInfo, u8Reg == 0 ? "INC" : "DEC");
    }

    if ((u32Flags & OPF_FF_GROUP) != 0) {
        if (u8Reg == 7)
            return false;
        static const char* const apszCall[7] = {
            "INC", "DEC", "CALL", "CALLF", "JMP", "JMPF", "PUSH"
        };
        Set_Mnemonic(rInfo, apszCall[u8Reg]);
    }

    if ((u32Flags & OPF_GROUP6) != 0) {
        if (u8Reg > 5)
            return false;
        static const char* const apszDesc[6] = {
            "SLDT", "STR", "LLDT", "LTR", "VERR", "VERW"
        };
        Set_Mnemonic(rInfo, apszDesc[u8Reg]);
    }

    if ((u32Flags & OPF_GROUP8) != 0) {
        if (u8Reg < 4)
            return false;
        static const char* const apszBit[4] = { "BT", "BTS", "BTR", "BTC" };
        Set_Mnemonic(rInfo, apszBit[u8Reg - 4]);
    }

    if ((u32Flags & OPF_GROUP12) != 0) {
        if (u8Reg != 2 && u8Reg != 4 && u8Reg != 6)
            return false;
        Set_Mnemonic(rInfo, "PSHIFT");
    }

    if ((u32Flags & OPF_GROUP14) != 0) {
        if (u8Reg != 2 && u8Reg != 3 && u8Reg != 6 && u8Reg != 7)
            return false;
        Set_Mnemonic(rInfo, "PSHIFT");
    }

    if ((u32Flags & OPF_GROUP3) != 0) {
        static const char* const apszGrp3[8] = {
            "TEST", "TEST", "NOT", "NEG", "MUL", "IMUL", "DIV", "IDIV"
        };
        Set_Mnemonic(rInfo, apszGrp3[u8Reg]);
    }

    if (u8Map == 0 && u8Opcode >= 0x70 && u8Opcode <= 0x7F)
        Set_Cc_Mnemonic(rInfo, "J", u8Opcode & 0xFu);
    else if (u8Map == 1 && u8Opcode >= 0x40 && u8Opcode <= 0x4F)
        Set_Cc_Mnemonic(rInfo, "CMOV", u8Opcode & 0xFu);
    else if (u8Map == 1 && u8Opcode >= 0x80 && u8Opcode <= 0x8F)
        Set_Cc_Mnemonic(rInfo, "J", u8Opcode & 0xFu);
    else if (u8Map == 1 && u8Opcode >= 0x90 && u8Opcode <= 0x9F)
        Set_Cc_Mnemonic(rInfo, "SET", u8Opcode & 0xFu);

    return true;
}

} // namespace

InsnInfo Decode(const u8* pBytes, u32 u32Count) {
    InsnInfo oInfo = {};
    if (pBytes == nullptr || u32Count == 0)
        return oInfo;

    // ---- prefixes -------------------------------------------------------
    u32  u32Pos = 0;
    bool bOperand16 = false;
    bool bAddress32 = false;
    bool bLock = false;
    bool bRep = false;
    bool bRepne = false;
    u8   u8Rex = 0;

    for (;;) {
        if (u32Pos >= u32Count || u32Pos >= ANIMUS_INSN_MAX_BYTES)
            return oInfo;

        const u8 u8Byte = pBytes[u32Pos];

        if (u8Byte >= 0x40 && u8Byte <= 0x4F) {
            u8Rex = u8Byte;
            ++u32Pos;
            continue;
        }

        bool bLegacyPrefix = true;
        switch (u8Byte) {
        case 0x66: bOperand16 = true; break;
        case 0x67: bAddress32 = true; break;
        case 0xF0: bLock = true; break;
        case 0xF2: bRep = true; bRepne = true; break;
        case 0xF3: bRep = true; bRepne = false; break;
        case 0x2E:
        case 0x36:
        case 0x3E:
        case 0x26:
        case 0x64:
        case 0x65:
            break;
        default:
            bLegacyPrefix = false;
            break;
        }

        if (!bLegacyPrefix)
            break;

        // A legacy prefix after a REX byte cancels the REX.
        u8Rex = 0;
        ++u32Pos;
    }

    // ---- opcode ---------------------------------------------------------
    const u8 u8First = pBytes[u32Pos++];
    u8 u8Map = 0;
    u8 u8Opcode = u8First;

    if (u8First == 0x0F) {
        if (u32Pos >= u32Count)
            return oInfo;
        u8Opcode = pBytes[u32Pos++];
        u8Map = 1;
        if (u8Opcode == 0x38 || u8Opcode == 0x3A) {
            u8Map = (u8Opcode == 0x38) ? 2 : 3;
            if (u32Pos >= u32Count)
                return oInfo;
            u8Opcode = pBytes[u32Pos++];
        }
    }

    // VEX/EVEX prefixes are rejected rather than decoded: their length rules
    // differ and this decoder does not model them.
    if (u8Map == 0 &&
        (u8Opcode == 0xC4 || u8Opcode == 0xC5 || u8Opcode == 0x62))
        return oInfo;

    const OpDesc* pDesc = nullptr;
    if (u8Map == 0)
        pDesc = &g_aOneByte[u8Opcode];
    else if (u8Map == 1)
        pDesc = &g_aZeroF[u8Opcode];
    else if (u8Map == 2)
        pDesc = &g_oMap38;
    else
        pDesc = &g_oMap3A;

    const u32 u32Flags = pDesc->u32Flags;
    // An all-zero slot (a hole in the initializer) must never decode as a
    // zero-operand instruction.
    if ((u32Flags & OPF_INVALID) != 0 ||
        (u32Flags == 0 && pDesc->szMnemonic == nullptr))
        return oInfo;

    const bool bOperand16Final = bOperand16 && ((u8Rex & 0x08) == 0);

    oInfo.u8OpcodeMap = u8Map;
    oInfo.u8Opcode = u8Opcode;
    oInfo.u8Rex = u8Rex;

    Set_Mnemonic(oInfo, pDesc->szMnemonic);

    // ---- ModRM, SIB and displacement -----------------------------------
    u8 u8ModRm = 0;
    if ((u32Flags & OPF_MODRM) != 0) {
        if (u32Pos >= u32Count)
            return oInfo;
        u8ModRm = pBytes[u32Pos++];
        oInfo.bHasModRm = true;
        oInfo.u8ModRm = u8ModRm;

        const u8 u8Mod = static_cast<u8>((u8ModRm >> 6) & 3u);
        const u8 u8Rm = static_cast<u8>(u8ModRm & 7u);

        // MOV to/from CR/DR has no memory form in 64-bit mode.
        if ((u32Flags & OPF_MOD3) != 0 && u8Mod != 3)
            return oInfo;

        if (u8Mod != 3) {
            u32 u32Disp = 0;
            if (u8Rm == 4) {
                if (u32Pos >= u32Count)
                    return oInfo;
                const u8 u8Sib = pBytes[u32Pos++];
                if (u8Mod == 0 && (u8Sib & 7u) == 5u)
                    u32Disp = 4;
            } else if (u8Mod == 0 && u8Rm == 5) {
                u32Disp = 4;   // RIP-relative
            }

            if (u8Mod == 1)
                u32Disp = 1;
            else if (u8Mod == 2)
                u32Disp = 4;

            if (u32Disp > u32Count - u32Pos)
                return oInfo;
            u32Pos += u32Disp;
        }
    }

    if (!Refine_Group(oInfo, u32Flags, u8Map, u8Opcode, u8ModRm))
        return oInfo;

    // ---- remaining immediates ------------------------------------------
    u32 u32Imm = 0;
    u32 u32RelOff = 0;

    if ((u32Flags & OPF_IMM8) != 0)
        u32Imm += 1;
    if ((u32Flags & OPF_IMM16) != 0)
        u32Imm += 2;
    if ((u32Flags & OPF_IMM_Z) != 0)
        u32Imm += bOperand16Final ? 2u : 4u;
    if ((u32Flags & OPF_IMM_V) != 0) {
        if ((u8Rex & 0x08) != 0)
            u32Imm += 8;
        else
            u32Imm += bOperand16Final ? 2u : 4u;
    }
    if ((u32Flags & OPF_MOFFS) != 0)
        u32Imm += bAddress32 ? 4u : 8u;
    if ((u32Flags & OPF_ENTER) != 0)
        u32Imm += 3;
    if ((u32Flags & OPF_3DNOW) != 0)
        u32Imm += 1;
    if ((u32Flags & OPF_GROUP3) != 0) {
        const u8 u8Reg = static_cast<u8>((u8ModRm >> 3) & 7u);
        if (u8Reg <= 1) {
            if (u8Opcode == 0xF6)
                u32Imm += 1;
            else
                u32Imm += bOperand16Final ? 2u : 4u;
        }
    }
    if ((u32Flags & OPF_REL8) != 0) {
        u32RelOff = u32Pos;
        u32Imm += 1;
    }
    if ((u32Flags & OPF_REL32) != 0) {
        u32RelOff = u32Pos;
        u32Imm += 4;
    }

    if (u32Imm > u32Count - u32Pos)
        return oInfo;

    const u32 u32Length = u32Pos + u32Imm;
    if (u32Length > ANIMUS_INSN_MAX_BYTES)
        return oInfo;

    if ((u32Flags & OPF_REL8) != 0) {
        const s8 i8Rel = static_cast<s8>(pBytes[u32RelOff]);
        oInfo.u64Rel = static_cast<u64>(static_cast<s64>(i8Rel));
    } else if ((u32Flags & OPF_REL32) != 0) {
        const u32 u32Raw =
            static_cast<u32>(pBytes[u32RelOff]) |
            (static_cast<u32>(pBytes[u32RelOff + 1]) << 8) |
            (static_cast<u32>(pBytes[u32RelOff + 2]) << 16) |
            (static_cast<u32>(pBytes[u32RelOff + 3]) << 24);
        oInfo.u64Rel =
            static_cast<u64>(static_cast<s64>(static_cast<s32>(u32Raw)));
    }

    // F3 90 is PAUSE; every other 90 is a NOP/XCHG form.
    if (u8Map == 0 && u8Opcode == 0x90 && bRep && !bRepne && u8Rex == 0)
        Set_Mnemonic(oInfo, "PAUSE");

    oInfo.bValid      = true;
    oInfo.bRelative   = (u32Flags & (OPF_REL8 | OPF_REL32)) != 0;
    oInfo.bRexW       = (u8Rex & 0x08) != 0;
    oInfo.bOperand16  = bOperand16Final;
    oInfo.bAddress32  = bAddress32;
    oInfo.bLock       = bLock;
    oInfo.bRep        = bRep;
    oInfo.bRepne      = bRepne;
    oInfo.u8Length    = static_cast<u8>(u32Length);
    return oInfo;
}

} // namespace animus::disasm
