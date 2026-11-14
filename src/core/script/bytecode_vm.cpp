// SPDX-License-Identifier: MIT
#include "bytecode.hpp"

namespace animus::script {

namespace {

inline u8 Read_U8(VmState& s) {
    if (s.u32Ip >= s.u32Size) { s.bFault = true; return 0; }
    return s.pCode[s.u32Ip++];
}

inline u32 Read_U32(VmState& s) {
    if (s.u32Ip + 4 > s.u32Size) { s.bFault = true; return 0; }
    u32 v = 0;
    v |= static_cast<u32>(s.pCode[s.u32Ip])     ;
    v |= static_cast<u32>(s.pCode[s.u32Ip + 1]) << 8;
    v |= static_cast<u32>(s.pCode[s.u32Ip + 2]) << 16;
    v |= static_cast<u32>(s.pCode[s.u32Ip + 3]) << 24;
    s.u32Ip += 4;
    return v;
}

inline u64 Read_U64(VmState& s) {
    if (s.u32Ip + 8 > s.u32Size) { s.bFault = true; return 0; }
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= static_cast<u64>(s.pCode[s.u32Ip + i]) << (i * 8);
    s.u32Ip += 8;
    return v;
}

} // namespace

Status Execute(const u8* pProgram, u32 u32Size,
               const BytecodeContext& rCtx, u64* pu64Result) {
    if (!pProgram || u32Size == 0 || u32Size > ANIMUS_BYTECODE_MAX_SIZE)
        return Status::FAILED;

    VmState s = {};
    s.pCode   = pProgram;
    s.u32Size = u32Size;
    s.pCtx    = &rCtx;

    // 64K instruction limit to prevent infinite loops from locking up an
    // LP's exit handler; a reasonable program's total opcode count is far
    // below this.
    constexpr u32 MAX_INSNS = 65536;
    u32 u32Insns = 0;

    while (s.u32Ip < s.u32Size && !s.bFault && u32Insns < MAX_INSNS) {
        ++u32Insns;
        const auto eOp = static_cast<Op>(Read_U8(s));
        if (s.bFault) break;

        u64 a, b;

        switch (eOp) {
        case Op::PUSH_IMM:
            Vm_Push(s, Read_U64(s));
            break;

        case Op::PUSH_REG: {
            const u8 u8Idx = Read_U8(s);
            if (u8Idx < 18)
                Vm_Push(s, s.pCtx->aRegs[u8Idx]);
            else
                s.bFault = true;
            break;
        }

        case Op::DUP:
            if (s.u32Sp == 0) { s.bFault = true; break; }
            Vm_Push(s, s.aStack[s.u32Sp - 1]);
            break;

        case Op::DROP:
            if (!Vm_Pop(s, a)) break;
            break;

        case Op::SWAP:
            if (s.u32Sp < 2) { s.bFault = true; break; }
            { u64 t = s.aStack[s.u32Sp - 1];
              s.aStack[s.u32Sp - 1] = s.aStack[s.u32Sp - 2];
              s.aStack[s.u32Sp - 2] = t; }
            break;

        // Arithmetic
        case Op::ADD: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a + b); break;
        case Op::SUB: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a - b); break;
        case Op::MUL: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a * b); break;
        case Op::DIV:
            if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break;
            if (b == 0) { s.bFault = true; break; }
            Vm_Push(s, a / b);
            break;
        case Op::MOD:
            if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break;
            if (b == 0) { s.bFault = true; break; }
            Vm_Push(s, a % b);
            break;

        // Bitwise
        case Op::AND: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a & b); break;
        case Op::OR:  if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a | b); break;
        case Op::XOR: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a ^ b); break;
        case Op::NOT: if (!Vm_Pop(s, a)) break; Vm_Push(s, ~a); break;
        case Op::SHL:
            if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break;
            Vm_Push(s, (b < 64) ? (a << b) : 0);
            break;
        case Op::SHR:
            if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break;
            Vm_Push(s, (b < 64) ? (a >> b) : 0);
            break;

        // Comparison (unsigned)
        case Op::EQ: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a == b ? 1 : 0); break;
        case Op::NE: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a != b ? 1 : 0); break;
        case Op::LT: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a < b  ? 1 : 0); break;
        case Op::LE: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a <= b ? 1 : 0); break;
        case Op::GT: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a > b  ? 1 : 0); break;
        case Op::GE: if (!Vm_Pop(s, b) || !Vm_Pop(s, a)) break; Vm_Push(s, a >= b ? 1 : 0); break;

        // Control flow
        case Op::JMP: {
            const u32 u32Off = Read_U32(s);
            if (u32Off >= s.u32Size) { s.bFault = true; break; }
            s.u32Ip = u32Off;
            break;
        }
        case Op::JZ: {
            const u32 u32Off = Read_U32(s);
            if (!Vm_Pop(s, a)) break;
            if (a == 0) {
                if (u32Off >= s.u32Size) { s.bFault = true; break; }
                s.u32Ip = u32Off;
            }
            break;
        }
        case Op::JNZ: {
            const u32 u32Off = Read_U32(s);
            if (!Vm_Pop(s, a)) break;
            if (a != 0) {
                if (u32Off >= s.u32Size) { s.bFault = true; break; }
                s.u32Ip = u32Off;
            }
            break;
        }

        case Op::CALL_INTRINSIC: {
            const u8 u8Idx = Read_U8(s);
            if (Dispatch_Intrinsic(u8Idx, s) != Status::OK)
                s.bFault = true;
            break;
        }

        case Op::RET:
            if (s.u32Sp == 0) { s.bFault = true; break; }
            if (pu64Result) *pu64Result = s.aStack[s.u32Sp - 1];
            return Status::OK;

        case Op::HALT:
            return Status::FAILED;

        default:
            s.bFault = true;
            break;
        }
    }

    return Status::FAILED;
}

} // namespace animus::script
