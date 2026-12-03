// SPDX-License-Identifier: MIT
//
// High-level symbol resolver: wraps PdbReader and ties loaded modules
// (each with an image base and a parsed PDB) into a single lookup
// surface that the GDB stub, CLI, and Lua bindings all share.
#pragma once

#include "../shared/types.hpp"
#include "pdb_reader.hpp"
#include <string>
#include <vector>
#include <memory>

namespace animus::symbols {

struct LoadedModule {
    std::string              oName;
    u64                      u64ImageBase = 0;
    std::unique_ptr<PdbReader> pPdb;
};

class Resolver {
public:
    bool Load_Module(const char* pszModName, const char* pszPdbPath, u64 u64ImageBase);
    void Unload_Module(const char* pszModName);

    // Name -> VA. Tries "module!name" syntax first; plain "name" searches
    // all loaded modules in load order.
    bool Resolve_Name(const char* pszName, u64& ru64Va) const;

    // VA -> nearest symbol name + offset.
    bool Resolve_Va(u64 u64Va, std::string& roName, u32& ru32Offset) const;

    const std::vector<LoadedModule>& Modules() const { return m_aModules; }

private:
    std::vector<LoadedModule> m_aModules;
};

Resolver& Global_Resolver();

} // namespace animus::symbols
