// SPDX-License-Identifier: MIT
//
// MSF (Multi-Stream File) container reader — the outer envelope of
// every PDB file. Enough to extract individual numbered streams by
// index; the caller (pdb_reader.hpp) interprets stream contents.
//
// HyperDbg brings in dbghelp.dll + pdbex for this. We parse it
// ourselves — the format is documented enough and small enough that
// a standalone reader is simpler than a DLL dep chain.
#pragma once

#include "../shared/types.hpp"
#include <vector>
#include <string>

namespace animus::symbols {

class MsfReader {
public:
    bool Open(const char* pszPath);

    u32 Stream_Count() const { return m_u32StreamCount; }
    bool Read_Stream(u32 u32Index, std::vector<u8>& rOut) const;

private:
    std::vector<u8> m_oFile;
    u32 m_u32PageSize    = 0;
    u32 m_u32StreamCount = 0;

    struct StreamInfo {
        u32 u32Size;
        std::vector<u32> aPages;
    };
    std::vector<StreamInfo> m_aStreams;

    bool Parse();
    u32 Pages_For_Size(u32 u32Size) const;
};

} // namespace animus::symbols
