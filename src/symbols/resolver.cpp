// SPDX-License-Identifier: MIT
#include "resolver.hpp"
#include <cstring>

namespace animus::symbols {

bool Resolver::Load_Module(const char* pszModName, const char* pszPdbPath, u64 u64ImageBase) {
    auto pPdb = std::make_unique<PdbReader>();
    if (!pPdb->Open(pszPdbPath)) return false;

    LoadedModule oMod;
    oMod.oName = pszModName;
    oMod.u64ImageBase = u64ImageBase;
    oMod.pPdb = std::move(pPdb);
    m_aModules.push_back(std::move(oMod));
    return true;
}

void Resolver::Unload_Module(const char* pszModName) {
    for (auto it = m_aModules.begin(); it != m_aModules.end(); ++it) {
        if (it->oName == pszModName) {
            m_aModules.erase(it);
            return;
        }
    }
}

bool Resolver::Resolve_Name(const char* pszName, u64& ru64Va) const {
    // Try "module!symbol" syntax
    const char* pBang = strchr(pszName, '!');
    if (pBang) {
        const std::string oModName(pszName, pBang);
        const char* pSymName = pBang + 1;
        for (const auto& rMod : m_aModules) {
            if (rMod.oName == oModName) {
                u32 u32Rva = 0;
                if (rMod.pPdb->Resolve_Name(pSymName, u32Rva)) {
                    ru64Va = rMod.u64ImageBase + u32Rva;
                    return true;
                }
            }
        }
        return false;
    }

    // Plain name: search all modules
    for (const auto& rMod : m_aModules) {
        u32 u32Rva = 0;
        if (rMod.pPdb->Resolve_Name(pszName, u32Rva)) {
            ru64Va = rMod.u64ImageBase + u32Rva;
            return true;
        }
    }
    return false;
}

bool Resolver::Resolve_Va(u64 u64Va, std::string& roName, u32& ru32Offset) const {
    for (const auto& rMod : m_aModules) {
        if (u64Va >= rMod.u64ImageBase) {
            const u32 u32Rva = static_cast<u32>(u64Va - rMod.u64ImageBase);
            std::string oSymName;
            u32 u32Off = 0;
            if (rMod.pPdb->Resolve_Rva(u32Rva, oSymName, u32Off)) {
                roName = rMod.oName + "!" + oSymName;
                ru32Offset = u32Off;
                return true;
            }
        }
    }
    return false;
}

static Resolver s_oResolver;
Resolver& Global_Resolver() { return s_oResolver; }

} // namespace animus::symbols
