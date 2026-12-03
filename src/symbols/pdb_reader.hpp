// SPDX-License-Identifier: MIT
//
// Minimal PDB reader: enough for publics (RVA <-> symbol name) and a
// small curated set of type/field-offset queries against the TPI stream.
// No dbghelp.dll dependency.
#pragma once

#include "../shared/types.hpp"
#include "msf.hpp"
#include <string>
#include <vector>
#include <unordered_map>

namespace animus::symbols {

struct PdbSymbol {
    std::string oName;
    u32         u32Rva = 0;
    u16         u16Section = 0;
};

class PdbReader {
public:
    bool Open(const char* pszPath);

    // Public symbols
    const std::vector<PdbSymbol>& Symbols() const { return m_aSymbols; }

    // Name -> RVA lookup (first match)
    bool Resolve_Name(const char* pszName, u32& ru32Rva) const;

    // RVA -> nearest symbol name (linear scan; fine for a debugger's
    // "where am I?" display, not for a hot path)
    bool Resolve_Rva(u32 u32Rva, std::string& roName, u32& ru32Offset) const;

private:
    MsfReader m_oMsf;
    std::vector<PdbSymbol> m_aSymbols;
    std::unordered_map<std::string, u32> m_oNameToIdx;

    bool Parse_Publics();
    bool Parse_Dbi_Header(u32& ru32PublicsStream, u32& ru32SymbolsStream);
};

} // namespace animus::symbols
