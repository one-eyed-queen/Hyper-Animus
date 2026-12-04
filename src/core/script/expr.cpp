// SPDX-License-Identifier: MIT
#include "expr.hpp"

namespace animus::script {

namespace {

struct Parser {
    const char*   pszExpr;
    u32           u32Pos;
    const ExprVar* pVars;
    u32           u32VarCount;
    bool          bError;
    u32           u32ErrorPos;
    u32           u32Depth;
};

void Fail(Parser& p) {
    if (!p.bError) {
        p.bError      = true;
        p.u32ErrorPos = p.u32Pos;
    }
}

void Skip_Ws(Parser& p) {
    while (p.pszExpr[p.u32Pos] == ' ' || p.pszExpr[p.u32Pos] == '\t')
        ++p.u32Pos;
}

bool Peek(Parser& p, char c) {
    Skip_Ws(p);
    return p.pszExpr[p.u32Pos] == c;
}

bool Match(Parser& p, char c) {
    if (!Peek(p, c))
        return false;
    ++p.u32Pos;
    return true;
}

bool Match2(Parser& p, char c1, char c2) {
    Skip_Ws(p);
    if (p.pszExpr[p.u32Pos] == c1 && p.pszExpr[p.u32Pos + 1] == c2) {
        p.u32Pos += 2;
        return true;
    }
    return false;
}

bool Is_Digit(char c) { return c >= '0' && c <= '9'; }
bool Is_Alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
bool Is_Alnum(char c) { return Is_Alpha(c) || Is_Digit(c); }

u32 Hex_Val(char c) {
    if (c >= '0' && c <= '9') return static_cast<u32>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<u32>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<u32>(c - 'A' + 10);
    return 0xFFFFFFFFu;
}

bool Name_Equals(const char* pszStart, u32 u32Len, const char* pszName) {
    for (u32 i = 0; i < u32Len; ++i) {
        if (pszName[i] == 0 || pszStart[i] != pszName[i])
            return false;
    }
    return pszName[u32Len] == 0;
}

u64 Parse_Primary(Parser& p);

u64 Parse_Unary(Parser& p) {
    // Guards unary chains (`!!!!...`, `----...`) as well as parenthesised
    // recursion from the primary rule: keep the recursive descent inside a
    // fixed stack budget on a kernel stack.
    if (p.u32Depth >= ANIMUS_EXPR_MAX_DEPTH) {
        Fail(p);
        return 0;
    }
    ++p.u32Depth;

    u64 v;
    if (Match(p, '!'))
        v = Parse_Unary(p) == 0 ? 1ull : 0ull;
    else if (Match(p, '~'))
        v = ~Parse_Unary(p);
    else if (Match(p, '-'))
        v = 0ull - Parse_Unary(p);
    else
        v = Parse_Primary(p);

    --p.u32Depth;
    return v;
}

u64 Parse_Mul(Parser& p) {
    u64 v = Parse_Unary(p);
    for (;;) {
        if (Match(p, '*')) {
            v *= Parse_Unary(p);
        } else if (Peek(p, '/')) {
            ++p.u32Pos;
            const u64 d = Parse_Unary(p);
            if (d == 0) { Fail(p); return 0; }
            v /= d;
        } else if (Peek(p, '%')) {
            ++p.u32Pos;
            const u64 d = Parse_Unary(p);
            if (d == 0) { Fail(p); return 0; }
            v %= d;
        } else {
            return v;
        }
        if (p.bError) return 0;
    }
}

u64 Parse_Add(Parser& p) {
    u64 v = Parse_Mul(p);
    for (;;) {
        if (Match(p, '+')) {
            v += Parse_Mul(p);
        } else if (Match(p, '-')) {
            v -= Parse_Mul(p);
        } else {
            return v;
        }
        if (p.bError) return 0;
    }
}

u64 Parse_Shift(Parser& p) {
    u64 v = Parse_Add(p);
    for (;;) {
        if (Match2(p, '<', '<')) {
            v <<= (Parse_Add(p) & 63);
        } else if (Match2(p, '>', '>')) {
            v >>= (Parse_Add(p) & 63);
        } else {
            return v;
        }
        if (p.bError) return 0;
    }
}

u64 Parse_Relation(Parser& p) {
    u64 v = Parse_Shift(p);
    for (;;) {
        if (Match2(p, '<', '=')) {
            const u64 rhs = Parse_Shift(p);
            v = (v <= rhs) ? 1ull : 0ull;
        } else if (Match2(p, '>', '=')) {
            const u64 rhs = Parse_Shift(p);
            v = (v >= rhs) ? 1ull : 0ull;
        } else if (Peek(p, '<')) {
            ++p.u32Pos;
            const u64 rhs = Parse_Shift(p);
            v = (v < rhs) ? 1ull : 0ull;
        } else if (Peek(p, '>')) {
            ++p.u32Pos;
            const u64 rhs = Parse_Shift(p);
            v = (v > rhs) ? 1ull : 0ull;
        } else {
            return v;
        }
        if (p.bError) return 0;
    }
}

u64 Parse_Equality(Parser& p) {
    u64 v = Parse_Relation(p);
    for (;;) {
        if (Match2(p, '=', '=')) {
            v = (v == Parse_Relation(p)) ? 1ull : 0ull;
        } else if (Match2(p, '!', '=')) {
            v = (v != Parse_Relation(p)) ? 1ull : 0ull;
        } else {
            return v;
        }
        if (p.bError) return 0;
    }
}

u64 Parse_BitAnd(Parser& p) {
    u64 v = Parse_Equality(p);
    while (!p.bError && Peek(p, '&') && p.pszExpr[p.u32Pos + 1] != '&') {
        ++p.u32Pos;
        v &= Parse_Equality(p);
    }
    return v;
}

u64 Parse_BitXor(Parser& p) {
    u64 v = Parse_BitAnd(p);
    while (!p.bError && Peek(p, '^')) {
        ++p.u32Pos;
        v ^= Parse_BitAnd(p);
    }
    return v;
}

u64 Parse_BitOr(Parser& p) {
    u64 v = Parse_BitXor(p);
    while (!p.bError && Peek(p, '|') && p.pszExpr[p.u32Pos + 1] != '|') {
        ++p.u32Pos;
        v |= Parse_BitXor(p);
    }
    return v;
}

u64 Parse_LogAnd(Parser& p) {
    u64 v = Parse_BitOr(p);
    while (!p.bError && Match2(p, '&', '&')) {
        const u64 rhs = Parse_BitOr(p);
        v = (v != 0 && rhs != 0) ? 1ull : 0ull;
    }
    return v;
}

u64 Parse_LogOr(Parser& p) {
    u64 v = Parse_LogAnd(p);
    while (!p.bError && Match2(p, '|', '|')) {
        const u64 rhs = Parse_LogAnd(p);
        v = (v != 0 || rhs != 0) ? 1ull : 0ull;
    }
    return v;
}

u64 Parse_Ternary(Parser& p) {
    u64 v = Parse_LogOr(p);
    if (p.bError || !Match(p, '?'))
        return v;
    const u64 vTrue  = Parse_Ternary(p);
    if (p.bError || !Match(p, ':')) { Fail(p); return 0; }
    const u64 vFalse = Parse_Ternary(p);
    return v != 0 ? vTrue : vFalse;
}

u64 Parse_Number(Parser& p) {
    u32 u32Base = 10;
    if (p.pszExpr[p.u32Pos] == '0' &&
        (p.pszExpr[p.u32Pos + 1] == 'x' || p.pszExpr[p.u32Pos + 1] == 'X')) {
        u32Base = 16;
        p.u32Pos += 2;
    } else if (p.pszExpr[p.u32Pos] == '0' &&
               (p.pszExpr[p.u32Pos + 1] == 'b' || p.pszExpr[p.u32Pos + 1] == 'B')) {
        u32Base = 2;
        p.u32Pos += 2;
    }

    u64 v = 0;
    bool bAny = false;
    for (;;) {
        const char c = p.pszExpr[p.u32Pos];
        u32 u32Digit;
        if (u32Base == 16)  u32Digit = Hex_Val(c);
        else if (u32Base == 2)
            u32Digit = (c == '0' || c == '1')
                           ? static_cast<u32>(c - '0') : 0xFFFFFFFFu;
        else
            u32Digit = Is_Digit(c) ? static_cast<u32>(c - '0') : 0xFFFFFFFFu;

        if (u32Digit == 0xFFFFFFFFu || u32Digit >= u32Base)
            break;
        if (v > (~0ull - u32Digit) / u32Base) { Fail(p); return 0; }
        v = v * u32Base + u32Digit;
        ++p.u32Pos;
        bAny = true;
    }
    if (!bAny) { Fail(p); return 0; }
    return v;
}

u64 Parse_Primary(Parser& p) {
    Skip_Ws(p);

    if (Match(p, '(')) {
        if (p.u32Depth >= ANIMUS_EXPR_MAX_DEPTH) { Fail(p); return 0; }
        ++p.u32Depth;
        const u64 v = Parse_Ternary(p);
        --p.u32Depth;
        if (!Match(p, ')')) { Fail(p); return 0; }
        return v;
    }

    if (Is_Digit(p.pszExpr[p.u32Pos]))
        return Parse_Number(p);

    if (Is_Alpha(p.pszExpr[p.u32Pos])) {
        const u32 u32Start = p.u32Pos;
        while (Is_Alnum(p.pszExpr[p.u32Pos]))
            ++p.u32Pos;
        const u32 u32Len = p.u32Pos - u32Start;
        for (u32 i = 0; i < p.u32VarCount; ++i) {
            if (Name_Equals(p.pszExpr + u32Start, u32Len, p.pVars[i].aName))
                return p.pVars[i].u64Value;
        }
        p.u32Pos = u32Start;
        Fail(p);
        return 0;
    }

    Fail(p);
    return 0;
}

} // namespace

ExprResult Evaluate(const char* pszExpr, const ExprVar* pVars, u32 u32VarCount) {
    ExprResult r = {};
    if (pszExpr == nullptr || u32VarCount > ANIMUS_EXPR_MAX_VARS ||
        (u32VarCount != 0 && pVars == nullptr)) {
        return r;
    }

    Parser p = {};
    p.pszExpr    = pszExpr;
    p.pVars      = pVars;
    p.u32VarCount = u32VarCount;

    const u64 u64Value = Parse_Ternary(p);
    Skip_Ws(p);
    if (p.bError || p.pszExpr[p.u32Pos] != 0) {
        r.u32ErrorPos = p.bError ? p.u32ErrorPos : p.u32Pos;
        return r;
    }
    r.bValid   = true;
    r.u64Value = u64Value;
    return r;
}

} // namespace animus::script
