// SPDX-License-Identifier: MIT
#include "pdb_reader.hpp"
#include <cstring>
#include <algorithm>

namespace animus::symbols {

namespace {

#pragma pack(push, 1)
struct DbiHeader {
    u32 u32Sig;
    u32 u32Version;
    u32 u32Age;
    u16 u16GsSymStream;
    u16 u16BuildVer;
    u16 u16PsSymStream;   // publics stream
    u16 u16PdbDllVer;
    u16 u16SymRecordStream;
    u16 u16PdbDllRbld;
    u32 u32ModInfoSize;
    u32 u32SectionContribSize;
    u32 u32SectionMapSize;
    u32 u32SrcInfoSize;
    u32 u32TypeServerMapSize;
    u32 u32MfcTypeServerIdx;
    u32 u32OptDbgHdrSize;
    u32 u32EcSubstreamSize;
    u16 u16Flags;
    u16 u16Machine;
    u32 u32Padding;
};

// CV_SYMBOL_HEADER + S_PUB32 record
struct PubSym32 {
    u16 u16Len;
    u16 u16Kind;      // 0x110E = S_PUB32
    u32 u32Flags;
    u32 u32Offset;
    u16 u16Segment;
    // followed by NUL-terminated name
};
#pragma pack(pop)

constexpr u16 S_PUB32 = 0x110E;

// Section contribution entry for section-to-RVA mapping
#pragma pack(push, 1)
struct SectionContrib {
    u16 u16Section;
    u16 _pad1;
    u32 u32Offset;
    u32 u32Size;
    u32 u32Characteristics;
    u16 u16ModIdx;
    u16 _pad2;
    u32 u32DataCrc;
    u32 u32RelocCrc;
};
struct SectionMapHeader {
    u16 u16Count;
    u16 u16LogCount;
};
struct SectionMapEntry {
    u16 u16Flags;
    u16 u16Ovl;
    u16 u16Group;
    u16 u16Frame;
    u16 u16SecName;
    u16 u16ClassName;
    u32 u32Offset;
    u32 u32SecByteLength;
};
#pragma pack(pop)

} // namespace

bool PdbReader::Open(const char* pszPath) {
    if (!m_oMsf.Open(pszPath)) return false;
    return Parse_Publics();
}

bool PdbReader::Parse_Dbi_Header(u32& ru32PublicsStream, u32& ru32SymbolsStream) {
    // Stream 3 = DBI stream in PDB 7.0
    std::vector<u8> oDbi;
    if (!m_oMsf.Read_Stream(3, oDbi)) return false;
    if (oDbi.size() < sizeof(DbiHeader)) return false;
    const auto* pH = reinterpret_cast<const DbiHeader*>(oDbi.data());
    ru32PublicsStream = pH->u16PsSymStream;
    ru32SymbolsStream = pH->u16SymRecordStream;
    return true;
}

bool PdbReader::Parse_Publics() {
    u32 u32PubStream = 0, u32SymStream = 0;
    if (!Parse_Dbi_Header(u32PubStream, u32SymStream)) return false;

    // The symbol record stream holds the actual S_PUB32 records
    std::vector<u8> oSymData;
    if (!m_oMsf.Read_Stream(u32SymStream, oSymData)) return false;

    u32 u32Off = 0;
    while (u32Off + sizeof(PubSym32) <= oSymData.size()) {
        const auto* pRec = reinterpret_cast<const PubSym32*>(oSymData.data() + u32Off);
        const u32 u32RecLen = pRec->u16Len + 2;   // u16Len doesn't include itself
        if (u32RecLen < sizeof(PubSym32) || u32Off + u32RecLen > oSymData.size()) break;

        if (pRec->u16Kind == S_PUB32) {
            const char* pName = reinterpret_cast<const char*>(pRec) + sizeof(PubSym32);
            const u32 u32MaxName = u32RecLen - sizeof(PubSym32);
            u32 u32NameLen = 0;
            while (u32NameLen < u32MaxName && pName[u32NameLen] != '\0') ++u32NameLen;

            PdbSymbol oSym;
            oSym.oName.assign(pName, u32NameLen);
            oSym.u32Rva     = pRec->u32Offset;
            oSym.u16Section = pRec->u16Segment;
            const u32 u32Idx = static_cast<u32>(m_aSymbols.size());
            m_oNameToIdx[oSym.oName] = u32Idx;
            m_aSymbols.push_back(std::move(oSym));
        }

        u32Off += u32RecLen;
        // Align to 4 bytes
        u32Off = (u32Off + 3) & ~3u;
    }

    return true;
}

bool PdbReader::Resolve_Name(const char* pszName, u32& ru32Rva) const {
    auto it = m_oNameToIdx.find(pszName);
    if (it == m_oNameToIdx.end()) return false;
    ru32Rva = m_aSymbols[it->second].u32Rva;
    return true;
}

bool PdbReader::Resolve_Rva(u32 u32Rva, std::string& roName, u32& ru32Offset) const {
    const PdbSymbol* pBest = nullptr;
    u32 u32BestDist = ~0u;
    for (const auto& rSym : m_aSymbols) {
        if (rSym.u32Rva <= u32Rva) {
            const u32 u32Dist = u32Rva - rSym.u32Rva;
            if (u32Dist < u32BestDist) {
                u32BestDist = u32Dist;
                pBest = &rSym;
            }
        }
    }
    if (!pBest) return false;
    roName = pBest->oName;
    ru32Offset = u32BestDist;
    return true;
}

} // namespace animus::symbols
