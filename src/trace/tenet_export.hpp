// SPDX-License-Identifier: MIT
//
// drained exit-trace entries -> on-disk trace file(s), user-mode only.
//
// AnimusExitTraceEntryOut has no GPRs (see driver/ioctl.hpp) - this is a
// VM-exit log, not an instruction trace, and most guest instructions between
// exits aren't recorded at all. Export_Tenet is honest about that: it only
// ever emits `rip=`, because any other key on a line in Tenet's text-trace
// format (checked against plugins/tenet/trace/file.py's _process_line) that
// isn't a known register or mr/mw/mrw raises and truncates the rest of that
// trace segment - there's no room in the format for cr3/pid/reason.
// Export_Sidecar_Csv is the real, complete export; use that for analysis and
// Export_Tenet only to get exit RIPs onto Tenet's timeline.
#pragma once

#include "../driver/ioctl.hpp"

namespace animus::trace {

// raw VMX exit reason / raw SVM VMEXIT_* code -> short mnemonic.
// u32Vendor is ANIMUS_TRACE_VMX/ANIMUS_TRACE_SVM. Common cases only - see the
// tables in the .cpp - unknown codes come back as "UNKNOWN", never guessed.
const char* Decode_Exit_Reason(u32 u32Vendor, u32 u32Reason);

// Writes a Tenet-compatible delta trace: one `rip=0x...` line per entry, in
// order. Every GPR Tenet's UI shows for this file will read back as 0x0 -
// that's the delta format treating "never set" as "unchanged since start",
// not a captured value. Good for timeline/IP navigation only; don't trust
// the register or memory panes against this file.
bool Export_Tenet(const char* pszPath, const AnimusExitTraceEntryOut* pEntries, u32 u32Count);

// Writes everything the ring actually captured: tsc, core, pid, cr3, rip,
// vendor, raw + decoded reason. This is the real record; Export_Tenet above
// is a lossy courtesy view for people who specifically want the Tenet UI.
bool Export_Sidecar_Csv(const char* pszPath, const AnimusExitTraceEntryOut* pEntries, u32 u32Count);

} // namespace animus::trace
