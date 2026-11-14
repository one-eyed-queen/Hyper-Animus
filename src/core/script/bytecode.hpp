// SPDX-License-Identifier: MIT
//
// Stack-based bytecode VM for VMX-root / SVM-root event filters.
//
// HyperDbg's approach: an LALR-generated C grammar + build-time Python
// toolchain + an AST interpreter that walks heap nodes from inside the
// exit handler. This codebase's approach: a 32-op stack machine with a
// fixed 128-slot stack, zero allocation, no interpreter loop larger than
// a switch. The compiler (user-mode, src/script/compiler.hpp) emits
// these opcodes; the VM (bytecode_vm.cpp) executes them inside the exit
// path at HIGH_LEVEL.
//
// Wire format: 1 byte opcode + up to 8 bytes immediate (little-endian,
// only for PUSH_IMM and JMP/JZ/CALL_INTRINSIC). Programs are capped at
// ANIMUS_BYTECODE_MAX_SIZE bytes; the VM refuses anything larger.
#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::script {

constexpr u32 ANIMUS_BYTECODE_MAX_SIZE  = 4096;
constexpr u32 ANIMUS_BYTECODE_MAX_STACK = 128;

// Opcodes. Single-byte encoding; operand width noted in comments.
// 0x00-0x0F: data movement
// 0x10-0x1F: arithmetic
// 0x20-0x2F: bitwise
// 0x30-0x3F: comparison
// 0x40-0x4F: control flow
// 0x50-0x5F: intrinsic calls
enum class Op : u8 {
    PUSH_IMM        = 0x00,  // +8 bytes LE immediate
    PUSH_REG        = 0x01,  // +1 byte register index (0=rax..17=rflags, same as expr.hpp)
    DUP             = 0x02,
    DROP            = 0x03,
    SWAP            = 0x04,

    ADD             = 0x10,
    SUB             = 0x11,
    MUL             = 0x12,
    DIV             = 0x13,  // unsigned; div-by-zero halts
    MOD             = 0x14,  // unsigned; mod-by-zero halts

    AND             = 0x20,
    OR              = 0x21,
    XOR             = 0x22,
    NOT             = 0x23,
    SHL             = 0x24,
    SHR             = 0x25,

    EQ              = 0x30,
    NE              = 0x31,
    LT              = 0x32,  // unsigned
    LE              = 0x33,
    GT              = 0x34,
    GE              = 0x35,

    JMP             = 0x40,  // +4 bytes LE absolute offset into program
    JZ              = 0x41,  // +4 bytes; pops top, jumps if zero
    JNZ             = 0x42,  // +4 bytes; pops top, jumps if non-zero

    CALL_INTRINSIC  = 0x50,  // +1 byte intrinsic index (see bytecode_intrinsics.cpp)

    RET             = 0x60,  // TOS is result; halt with Status::OK
    HALT            = 0x61,  // halt with Status::FAILED (filter rejected the event)
};

// Per-LP preallocated context the VM runs against. The exit handler fills
// aRegs before calling Execute(); the VM reads them via PUSH_REG.
struct BytecodeContext {
    u64 aRegs[18];       // same order as expr.hpp's ANIMUS_EXPR_REG_COUNT
    u64 u64Cr3;
    u64 u64ExitReason;   // raw vendor exit code
    u64 u64Qual;         // exit qualification / info1
    u64 u64Gpa;          // faulting GPA (EPT/NPT violations)
    u32 u32CoreId;
};

// Execute a bytecode program. Zero-alloc: the 128-slot stack lives on
// the caller's kernel stack (the exit handler's stack frame is already
// deep, but 128*8 = 1 KiB is well within the 12-KiB remaining on a
// typical Windows kernel stack after the trap frame; the exit handler's
// own frame is ~2 KiB). Returns OK when RET executes; FAILED when HALT
// executes or an error occurs (div-by-zero, stack over/underflow, OOB
// jump, oversized program). *pu64Result receives TOS on RET.
// VM internal state — shared between bytecode_vm.cpp and
// bytecode_intrinsics.cpp so Dispatch_Intrinsic can push/pop the
// stack. Not meant for external callers; Execute() is the public entry.
struct VmState {
    const u8*              pCode;
    u32                    u32Size;
    u32                    u32Ip;
    u64                    aStack[ANIMUS_BYTECODE_MAX_STACK];
    u32                    u32Sp;     // points past TOS (next free slot)
    const BytecodeContext* pCtx;
    bool                   bFault;
};

inline bool Vm_Push(VmState& s, u64 v) {
    if (s.u32Sp >= ANIMUS_BYTECODE_MAX_STACK) { s.bFault = true; return false; }
    s.aStack[s.u32Sp++] = v;
    return true;
}

inline bool Vm_Pop(VmState& s, u64& v) {
    if (s.u32Sp == 0) { s.bFault = true; return false; }
    v = s.aStack[--s.u32Sp];
    return true;
}

Status Dispatch_Intrinsic(u8 u8Index, VmState& rState);

Status Execute(const u8* pProgram, u32 u32Size,
               const BytecodeContext& rCtx, u64* pu64Result);

} // namespace animus::script
