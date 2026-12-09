// SPDX-License-Identifier: MIT
//
// Deliberately NOT the multi-pane, live-redrawing console UI the
// roadmap's wording ("status bar, log pane, layer overview") suggests.
// A raw-Console-API redraw loop has enough cursor/resize/color edge
// cases that writing it correctly without ever running it on a real
// console is more "hope it works" than the rest of this codebase
// tolerates. This is sequential scroll-back output instead - every
// command's result just prints and stays on screen. Less impressive,
// actually correct.
#pragma once

#include "tui_startup.hpp"

namespace animus::tui {

void Render_Banner();
void Render_Environment(const EnvironmentProbe& rProbe);
void Render_Policy_Table();
void Render_Help();

} // namespace animus::tui
