// SPDX-License-Identifier: MIT
#include "msf.hpp"
#include <cstdio>
#include <cstring>

namespace animus::symbols {

namespace {

#pragma pack(push, 1)
struct MsfSuperBlock {
    char  acMagic[32];
    u32   u32PageSize;
    u32   u32FreePageMap;
    u32   u32NumPages;
    u32   u32DirectorySize;
    u32   u32Unknown;
    u32   u32DirectoryMapPage;
};
#pragma pack(pop)

static const char MSF_MAGIC[] = "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0";

} // namespace

bool MsfReader::Open(const char* pszPath) {
    FILE* pFile = fopen(pszPath, "rb");
    if (!pFile) return false;
    fseek(pFile, 0, SEEK_END);
    const long lSize = ftell(pFile);
    fseek(pFile, 0, SEEK_SET);
    if (lSize < static_cast<long>(sizeof(MsfSuperBlock))) { fclose(pFile); return false; }
    m_oFile.resize(static_cast<size_t>(lSize));
    if (fread(m_oFile.data(), 1, static_cast<size_t>(lSize), pFile) !=
        static_cast<size_t>(lSize)) {
        fclose(pFile);
        return false;
    }
    fclose(pFile);
    return Parse();
}

u32 MsfReader::Pages_For_Size(u32 u32Size) const {
    return (u32Size + m_u32PageSize - 1) / m_u32PageSize;
}

bool MsfReader::Parse() {
    if (m_oFile.size() < sizeof(MsfSuperBlock)) return false;
    const auto* pSb = reinterpret_cast<const MsfSuperBlock*>(m_oFile.data());

    if (memcmp(pSb->acMagic, MSF_MAGIC, sizeof(MSF_MAGIC) - 1) != 0) return false;

    m_u32PageSize = pSb->u32PageSize;
    if (m_u32PageSize == 0 || (m_u32PageSize & (m_u32PageSize - 1)) != 0) return false;

    // The directory map page holds page numbers for the stream directory
    const u32 u32DirPages = Pages_For_Size(pSb->u32DirectorySize);
    const u32 u32DirMapPages = Pages_For_Size(u32DirPages * sizeof(u32));

    // Read the directory-map page list (from the super block's pointer page)
    const u64 u64DirMapOff = static_cast<u64>(pSb->u32DirectoryMapPage) * m_u32PageSize;
    if (u64DirMapOff + u32DirMapPages * sizeof(u32) > m_oFile.size()) return false;
    const auto* pDirMapPages = reinterpret_cast<const u32*>(m_oFile.data() + u64DirMapOff);

    // Read the actual directory page list
    std::vector<u32> aDirPageNums(u32DirPages);
    u32 u32DirPagesRead = 0;
    for (u32 i = 0; i < u32DirMapPages && u32DirPagesRead < u32DirPages; ++i) {
        const u64 u64Off = static_cast<u64>(pDirMapPages[i]) * m_u32PageSize;
        const u32 u32Count = (u32DirPages - u32DirPagesRead < m_u32PageSize / sizeof(u32))
            ? (u32DirPages - u32DirPagesRead) : (m_u32PageSize / sizeof(u32));
        if (u64Off + u32Count * sizeof(u32) > m_oFile.size()) return false;
        memcpy(&aDirPageNums[u32DirPagesRead], m_oFile.data() + u64Off, u32Count * sizeof(u32));
        u32DirPagesRead += u32Count;
    }

    // Assemble the stream directory
    std::vector<u8> oDir(static_cast<size_t>(u32DirPages) * m_u32PageSize);
    for (u32 i = 0; i < u32DirPages; ++i) {
        const u64 u64Off = static_cast<u64>(aDirPageNums[i]) * m_u32PageSize;
        const u32 u32Chunk = (i + 1 == u32DirPages)
            ? (pSb->u32DirectorySize - i * m_u32PageSize) : m_u32PageSize;
        if (u64Off + u32Chunk > m_oFile.size()) return false;
        memcpy(oDir.data() + static_cast<size_t>(i) * m_u32PageSize,
               m_oFile.data() + u64Off, u32Chunk);
    }

    // Parse stream directory: u32 StreamCount, then u32[StreamCount] sizes,
    // then page lists for each stream.
    if (oDir.size() < sizeof(u32)) return false;
    const u32* pDir = reinterpret_cast<const u32*>(oDir.data());
    m_u32StreamCount = pDir[0];
    if (oDir.size() < sizeof(u32) + m_u32StreamCount * sizeof(u32)) return false;

    const u32* pSizes = pDir + 1;
    m_aStreams.resize(m_u32StreamCount);

    u32 u32PageOff = 1 + m_u32StreamCount;
    for (u32 s = 0; s < m_u32StreamCount; ++s) {
        m_aStreams[s].u32Size = pSizes[s];
        const u32 u32Np = Pages_For_Size(pSizes[s]);
        m_aStreams[s].aPages.resize(u32Np);
        if ((u32PageOff + u32Np) * sizeof(u32) > oDir.size()) return false;
        for (u32 p = 0; p < u32Np; ++p)
            m_aStreams[s].aPages[p] = reinterpret_cast<const u32*>(oDir.data())[u32PageOff + p];
        u32PageOff += u32Np;
    }

    return true;
}

bool MsfReader::Read_Stream(u32 u32Index, std::vector<u8>& rOut) const {
    if (u32Index >= m_u32StreamCount) return false;
    const auto& rInfo = m_aStreams[u32Index];
    rOut.resize(rInfo.u32Size);
    u32 u32Written = 0;
    for (u32 i = 0; i < rInfo.aPages.size() && u32Written < rInfo.u32Size; ++i) {
        const u64 u64Off = static_cast<u64>(rInfo.aPages[i]) * m_u32PageSize;
        const u32 u32Chunk = ((rInfo.u32Size - u32Written) < m_u32PageSize)
            ? (rInfo.u32Size - u32Written) : m_u32PageSize;
        if (u64Off + u32Chunk > m_oFile.size()) return false;
        memcpy(rOut.data() + u32Written, m_oFile.data() + u64Off, u32Chunk);
        u32Written += u32Chunk;
    }
    return true;
}

} // namespace animus::symbols
