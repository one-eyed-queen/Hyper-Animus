// SPDX-License-Identifier: MIT
#include "compiler.hpp"
#include <cstring>
#include <cstdlib>

namespace animus::script {

namespace {

// ---- Lexer ------------------------------------------------------------------

enum class Tok : u8 {
    NUM, IDENT, LPAREN, RPAREN, LBRACE, RBRACE, SEMI,
    PLUS, MINUS, STAR, SLASH, PERCENT,
    AMP, PIPE, CARET, TILDE, SHL, SHR,
    EQ, NE, LT, LE, GT, GE,
    AND, OR, NOT,
    QUESTION, COLON, COMMA,
    KW_IF, KW_ELSE, KW_RETURN,
    END, ERR,
};

struct Token {
    Tok         eTok = Tok::ERR;
    u64         u64Val = 0;
    const char* pStart = nullptr;
    u32         u32Len = 0;
};

struct Lexer {
    const char* pSrc;
    u32 u32Pos;
    u32 u32Len;

    void Init(const char* src) { pSrc = src; u32Pos = 0; u32Len = static_cast<u32>(strlen(src)); }

    void Skip_Ws() {
        while (u32Pos < u32Len && (pSrc[u32Pos] == ' ' || pSrc[u32Pos] == '\t' ||
               pSrc[u32Pos] == '\n' || pSrc[u32Pos] == '\r'))
            ++u32Pos;
    }

    Token Next() {
        Skip_Ws();
        if (u32Pos >= u32Len) return { Tok::END, 0, pSrc + u32Pos, 0 };
        const char* pS = pSrc + u32Pos;
        const char c = pSrc[u32Pos];

        // Number
        if (c >= '0' && c <= '9') {
            char* pEnd = nullptr;
            const u64 v = strtoull(pS, &pEnd, 0);
            const u32 len = static_cast<u32>(pEnd - pS);
            u32Pos += len;
            return { Tok::NUM, v, pS, len };
        }

        // Identifier / keyword
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
            u32 s = u32Pos;
            while (u32Pos < u32Len && ((pSrc[u32Pos] >= 'a' && pSrc[u32Pos] <= 'z') ||
                   (pSrc[u32Pos] >= 'A' && pSrc[u32Pos] <= 'Z') ||
                   (pSrc[u32Pos] >= '0' && pSrc[u32Pos] <= '9') || pSrc[u32Pos] == '_'))
                ++u32Pos;
            const u32 len = u32Pos - s;
            if (len == 2 && pSrc[s] == 'i' && pSrc[s+1] == 'f') return { Tok::KW_IF, 0, pS, len };
            if (len == 4 && !memcmp(pS, "else", 4)) return { Tok::KW_ELSE, 0, pS, len };
            if (len == 6 && !memcmp(pS, "return", 6)) return { Tok::KW_RETURN, 0, pS, len };
            return { Tok::IDENT, 0, pS, len };
        }

        // Two-char operators
        if (u32Pos + 1 < u32Len) {
            const char c2 = pSrc[u32Pos + 1];
            if (c == '<' && c2 == '<') { u32Pos += 2; return { Tok::SHL, 0, pS, 2 }; }
            if (c == '>' && c2 == '>') { u32Pos += 2; return { Tok::SHR, 0, pS, 2 }; }
            if (c == '=' && c2 == '=') { u32Pos += 2; return { Tok::EQ, 0, pS, 2 }; }
            if (c == '!' && c2 == '=') { u32Pos += 2; return { Tok::NE, 0, pS, 2 }; }
            if (c == '<' && c2 == '=') { u32Pos += 2; return { Tok::LE, 0, pS, 2 }; }
            if (c == '>' && c2 == '=') { u32Pos += 2; return { Tok::GE, 0, pS, 2 }; }
            if (c == '&' && c2 == '&') { u32Pos += 2; return { Tok::AND, 0, pS, 2 }; }
            if (c == '|' && c2 == '|') { u32Pos += 2; return { Tok::OR, 0, pS, 2 }; }
        }

        // Single-char
        ++u32Pos;
        switch (c) {
        case '(': return { Tok::LPAREN, 0, pS, 1 };
        case ')': return { Tok::RPAREN, 0, pS, 1 };
        case '{': return { Tok::LBRACE, 0, pS, 1 };
        case '}': return { Tok::RBRACE, 0, pS, 1 };
        case ';': return { Tok::SEMI, 0, pS, 1 };
        case '+': return { Tok::PLUS, 0, pS, 1 };
        case '-': return { Tok::MINUS, 0, pS, 1 };
        case '*': return { Tok::STAR, 0, pS, 1 };
        case '/': return { Tok::SLASH, 0, pS, 1 };
        case '%': return { Tok::PERCENT, 0, pS, 1 };
        case '&': return { Tok::AMP, 0, pS, 1 };
        case '|': return { Tok::PIPE, 0, pS, 1 };
        case '^': return { Tok::CARET, 0, pS, 1 };
        case '~': return { Tok::TILDE, 0, pS, 1 };
        case '!': return { Tok::NOT, 0, pS, 1 };
        case '<': return { Tok::LT, 0, pS, 1 };
        case '>': return { Tok::GT, 0, pS, 1 };
        case '?': return { Tok::QUESTION, 0, pS, 1 };
        case ':': return { Tok::COLON, 0, pS, 1 };
        case ',': return { Tok::COMMA, 0, pS, 1 };
        default:  return { Tok::ERR, 0, pS, 1 };
        }
    }
};

// ---- Compiler state ---------------------------------------------------------

struct Compiler {
    Lexer              oLex;
    Token              oCur;
    std::vector<u8>    oCode;
    bool               bError = false;
    std::string        oErrorMsg;
    u32                u32ErrorPos = 0;

    void Init(const char* pSrc) {
        oLex.Init(pSrc);
        Advance();
    }

    void Advance() { oCur = oLex.Next(); }

    void Error(const char* pMsg) {
        if (bError) return;
        bError = true;
        oErrorMsg = pMsg;
        u32ErrorPos = static_cast<u32>(oCur.pStart - oLex.pSrc);
    }

    bool Expect(Tok e) {
        if (oCur.eTok != e) { Error("unexpected token"); return false; }
        Advance();
        return true;
    }

    bool Match(Tok e) {
        if (oCur.eTok != e) return false;
        Advance();
        return true;
    }

    void Emit(Op o) { oCode.push_back(static_cast<u8>(o)); }
    void Emit_U8(u8 v) { oCode.push_back(v); }
    void Emit_U32(u32 v) {
        oCode.push_back(static_cast<u8>(v));
        oCode.push_back(static_cast<u8>(v >> 8));
        oCode.push_back(static_cast<u8>(v >> 16));
        oCode.push_back(static_cast<u8>(v >> 24));
    }
    void Emit_U64(u64 v) {
        for (u32 i = 0; i < 8; ++i) oCode.push_back(static_cast<u8>(v >> (i * 8)));
    }

    u32 Here() const { return static_cast<u32>(oCode.size()); }
    void Patch_U32(u32 off, u32 val) {
        oCode[off]   = static_cast<u8>(val);
        oCode[off+1] = static_cast<u8>(val >> 8);
        oCode[off+2] = static_cast<u8>(val >> 16);
        oCode[off+3] = static_cast<u8>(val >> 24);
    }

    // ---- Register names (same order as expr.hpp) ----------------------------
    int Reg_Index(const char* p, u32 len) {
        static const char* const apszRegs[] = {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
            "rip", "rflags",
        };
        for (int i = 0; i < 18; ++i) {
            const u32 nl = static_cast<u32>(strlen(apszRegs[i]));
            if (len == nl && !memcmp(p, apszRegs[i], nl)) return i;
        }
        return -1;
    }

    // ---- Intrinsic names ----------------------------------------------------
    struct IntrinsicDef { const char* pName; u8 u8Index; u8 u8Arity; };
    static constexpr IntrinsicDef aIntrinsics[] = {
        {"cr3",          0, 0},
        {"rip",          1, 0},
        {"pid",          2, 0},
        {"core_id",      3, 0},
        {"exit_reason",  4, 0},
        {"qual",         5, 0},
        {"gpa",          6, 0},
        {"rdmsr",        7, 1},
        {"rdpmc",        8, 1},
        {"io_in",        9, 2},
    };

    int Find_Intrinsic(const char* p, u32 len) {
        for (int i = 0; i < static_cast<int>(sizeof(aIntrinsics)/sizeof(aIntrinsics[0])); ++i) {
            if (len == static_cast<u32>(strlen(aIntrinsics[i].pName)) &&
                !memcmp(p, aIntrinsics[i].pName, len))
                return i;
        }
        return -1;
    }

    // ---- Recursive-descent parser -------------------------------------------

    // program := statement* EOF
    void Parse_Program() {
        while (oCur.eTok != Tok::END && !bError)
            Parse_Statement();
        // Implicit return 0 at end if no explicit return
        Emit(Op::PUSH_IMM); Emit_U64(0);
        Emit(Op::RET);
    }

    void Parse_Statement() {
        if (oCur.eTok == Tok::KW_IF) {
            Parse_If();
        } else if (oCur.eTok == Tok::KW_RETURN) {
            Advance();
            Parse_Expr();
            Expect(Tok::SEMI);
            Emit(Op::RET);
        } else {
            Parse_Expr();
            Expect(Tok::SEMI);
            Emit(Op::DROP);
        }
    }

    void Parse_If() {
        Advance(); // consume 'if'
        Expect(Tok::LPAREN);
        Parse_Expr();
        Expect(Tok::RPAREN);

        Emit(Op::JZ);
        const u32 u32ElseHole = Here();
        Emit_U32(0);

        Expect(Tok::LBRACE);
        while (oCur.eTok != Tok::RBRACE && oCur.eTok != Tok::END && !bError)
            Parse_Statement();
        Expect(Tok::RBRACE);

        if (oCur.eTok == Tok::KW_ELSE) {
            Advance();
            Emit(Op::JMP);
            const u32 u32EndHole = Here();
            Emit_U32(0);

            Patch_U32(u32ElseHole, Here());

            Expect(Tok::LBRACE);
            while (oCur.eTok != Tok::RBRACE && oCur.eTok != Tok::END && !bError)
                Parse_Statement();
            Expect(Tok::RBRACE);

            Patch_U32(u32EndHole, Here());
        } else {
            Patch_U32(u32ElseHole, Here());
        }
    }

    // Expression parsing: standard precedence climbing
    void Parse_Expr()    { Parse_Ternary(); }

    void Parse_Ternary() {
        Parse_LogOr();
        if (Match(Tok::QUESTION)) {
            Emit(Op::JZ);
            const u32 u32FalseHole = Here();
            Emit_U32(0);

            Parse_Expr();
            Expect(Tok::COLON);

            Emit(Op::JMP);
            const u32 u32EndHole = Here();
            Emit_U32(0);

            Patch_U32(u32FalseHole, Here());
            Parse_Ternary();
            Patch_U32(u32EndHole, Here());
        }
    }

    void Parse_LogOr() {
        Parse_LogAnd();
        while (oCur.eTok == Tok::OR && !bError) {
            Advance();
            // Short-circuit: if LHS non-zero, skip RHS and push 1
            Emit(Op::DUP);
            Emit(Op::JNZ);
            const u32 u32Skip = Here();
            Emit_U32(0);
            Emit(Op::DROP);
            Parse_LogAnd();
            Patch_U32(u32Skip, Here());
            // Normalize to 0/1
            Emit(Op::PUSH_IMM); Emit_U64(0);
            Emit(Op::NE);
        }
    }

    void Parse_LogAnd() {
        Parse_BitOr();
        while (oCur.eTok == Tok::AND && !bError) {
            Advance();
            Emit(Op::DUP);
            Emit(Op::JZ);
            const u32 u32Skip = Here();
            Emit_U32(0);
            Emit(Op::DROP);
            Parse_BitOr();
            Patch_U32(u32Skip, Here());
            Emit(Op::PUSH_IMM); Emit_U64(0);
            Emit(Op::NE);
        }
    }

    void Parse_BitOr() {
        Parse_BitXor();
        while (oCur.eTok == Tok::PIPE && !bError) { Advance(); Parse_BitXor(); Emit(Op::OR); }
    }

    void Parse_BitXor() {
        Parse_BitAnd();
        while (oCur.eTok == Tok::CARET && !bError) { Advance(); Parse_BitAnd(); Emit(Op::XOR); }
    }

    void Parse_BitAnd() {
        Parse_Equality();
        while (oCur.eTok == Tok::AMP && !bError) { Advance(); Parse_Equality(); Emit(Op::AND); }
    }

    void Parse_Equality() {
        Parse_Relational();
        while (!bError) {
            if (oCur.eTok == Tok::EQ) { Advance(); Parse_Relational(); Emit(Op::EQ); }
            else if (oCur.eTok == Tok::NE) { Advance(); Parse_Relational(); Emit(Op::NE); }
            else break;
        }
    }

    void Parse_Relational() {
        Parse_Shift();
        while (!bError) {
            if (oCur.eTok == Tok::LT) { Advance(); Parse_Shift(); Emit(Op::LT); }
            else if (oCur.eTok == Tok::LE) { Advance(); Parse_Shift(); Emit(Op::LE); }
            else if (oCur.eTok == Tok::GT) { Advance(); Parse_Shift(); Emit(Op::GT); }
            else if (oCur.eTok == Tok::GE) { Advance(); Parse_Shift(); Emit(Op::GE); }
            else break;
        }
    }

    void Parse_Shift() {
        Parse_Additive();
        while (!bError) {
            if (oCur.eTok == Tok::SHL) { Advance(); Parse_Additive(); Emit(Op::SHL); }
            else if (oCur.eTok == Tok::SHR) { Advance(); Parse_Additive(); Emit(Op::SHR); }
            else break;
        }
    }

    void Parse_Additive() {
        Parse_Multiplicative();
        while (!bError) {
            if (oCur.eTok == Tok::PLUS) { Advance(); Parse_Multiplicative(); Emit(Op::ADD); }
            else if (oCur.eTok == Tok::MINUS) { Advance(); Parse_Multiplicative(); Emit(Op::SUB); }
            else break;
        }
    }

    void Parse_Multiplicative() {
        Parse_Unary();
        while (!bError) {
            if (oCur.eTok == Tok::STAR) { Advance(); Parse_Unary(); Emit(Op::MUL); }
            else if (oCur.eTok == Tok::SLASH) { Advance(); Parse_Unary(); Emit(Op::DIV); }
            else if (oCur.eTok == Tok::PERCENT) { Advance(); Parse_Unary(); Emit(Op::MOD); }
            else break;
        }
    }

    void Parse_Unary() {
        if (oCur.eTok == Tok::MINUS) {
            Advance();
            Parse_Unary();
            // negate: push 0, swap, sub
            Emit(Op::PUSH_IMM); Emit_U64(0);
            Emit(Op::SWAP);
            Emit(Op::SUB);
            return;
        }
        if (oCur.eTok == Tok::TILDE) {
            Advance(); Parse_Unary(); Emit(Op::NOT);
            return;
        }
        if (oCur.eTok == Tok::NOT) {
            Advance(); Parse_Unary();
            Emit(Op::PUSH_IMM); Emit_U64(0);
            Emit(Op::EQ);
            return;
        }
        Parse_Primary();
    }

    void Parse_Primary() {
        if (oCur.eTok == Tok::NUM) {
            Emit(Op::PUSH_IMM); Emit_U64(oCur.u64Val);
            Advance();
            return;
        }

        if (oCur.eTok == Tok::LPAREN) {
            Advance();
            Parse_Expr();
            Expect(Tok::RPAREN);
            return;
        }

        if (oCur.eTok == Tok::IDENT) {
            const char* pName = oCur.pStart;
            const u32 u32NameLen = oCur.u32Len;
            Advance();

            // Check if it's an intrinsic call
            const int iIntr = Find_Intrinsic(pName, u32NameLen);
            if (iIntr >= 0 && oCur.eTok == Tok::LPAREN) {
                Advance();
                const u8 u8Arity = aIntrinsics[iIntr].u8Arity;
                for (u8 i = 0; i < u8Arity; ++i) {
                    if (i > 0) Expect(Tok::COMMA);
                    Parse_Expr();
                }
                Expect(Tok::RPAREN);
                Emit(Op::CALL_INTRINSIC);
                Emit_U8(aIntrinsics[iIntr].u8Index);
                return;
            }

            // Check if it's a register name
            const int iReg = Reg_Index(pName, u32NameLen);
            if (iReg >= 0) {
                Emit(Op::PUSH_REG);
                Emit_U8(static_cast<u8>(iReg));
                return;
            }

            Error("unknown identifier");
            return;
        }

        Error("expected expression");
    }
};

} // namespace

CompileResult Compile(const char* pszSource) {
    CompileResult oResult;
    if (!pszSource) {
        oResult.oError = "null source";
        return oResult;
    }

    Compiler oComp;
    oComp.Init(pszSource);
    oComp.Parse_Program();

    if (oComp.bError) {
        oResult.oError = oComp.oErrorMsg;
        oResult.u32ErrorPos = oComp.u32ErrorPos;
        return oResult;
    }

    if (oComp.oCode.size() > ANIMUS_BYTECODE_MAX_SIZE) {
        oResult.oError = "program exceeds size limit";
        return oResult;
    }

    oResult.bOk = true;
    oResult.oProgram = std::move(oComp.oCode);
    return oResult;
}

} // namespace animus::script
