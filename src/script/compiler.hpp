// SPDX-License-Identifier: MIT
//
// User-mode bytecode compiler. Recursive-descent parser that emits the
// opcodes defined in core/script/bytecode.hpp. The grammar is a strict
// superset of expr.hpp's expression grammar with the addition of:
//   - `if (cond) { body } [else { body }]`
//   - `return expr;`
//   - Intrinsic function calls: cr3(), rip(), pid(), core_id(),
//     exit_reason(), qual(), gpa(), rdmsr(idx), rdpmc(idx), io_in(port,sz)
//
// No loops (the VM has an instruction limit, but a source-level loop
// would invite careless O(n^2) filters that lock up exit handlers).
#pragma once

#include "../shared/types.hpp"
#include "../core/script/bytecode.hpp"
#include <string>
#include <vector>

namespace animus::script {

struct CompileResult {
    bool              bOk = false;
    std::string       oError;
    u32               u32ErrorPos = 0;
    std::vector<u8>   oProgram;
};

CompileResult Compile(const char* pszSource);

} // namespace animus::script
