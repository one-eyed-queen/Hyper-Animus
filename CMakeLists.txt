# Alternate build for the user-mode pieces - see premake5.lua's header
# comment for why. Same scope note applies here: Animus.sys
# (src/driver/Animus.vcxproj) stays on the native VS + WDK toolchain,
# not a CMake target - a WDK driver needs the WDK's own MSBuild
# integration, which plain CMake doesn't reproduce.
#
# Not verified to configure/build - nothing in this environment runs
# CMake against MSVC or clang-cl (Linux, no Windows SDK/WDK present).
cmake_minimum_required(VERSION 3.20)
project(Animus LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (MSVC)
    add_compile_options(/W4)
endif()

add_library(AnimusDll SHARED
    src/dll/animus_client.cpp
    src/dll/animus_client.hpp
)
target_compile_definitions(AnimusDll PRIVATE ANIMUS_DLL_EXPORT)

add_executable(AnimusCli
    src/dll/animus_cli.cpp
    src/dll/animus_client.cpp
)

# Not part of the hand-maintained Animus.sln yet - see src/gdb's own
# note on .vcxproj GUID registration. CMake doesn't have that problem.
add_executable(AnimusGdbStub
    src/gdb/gdb_main.cpp
    src/gdb/gdb_server.cpp
    src/gdb/gdb_server.hpp
    src/gdb/gdb_dispatch.cpp
    src/gdb/gdb_dispatch.hpp
    src/gdb/gdb_target_xml.hpp
    src/dll/animus_client.cpp
)
target_link_libraries(AnimusGdbStub PRIVATE ws2_32)

add_library(AnimusTraceTools STATIC
    src/trace/tenet_export.cpp
    src/trace/tenet_export.hpp
)

# Needs deps/luajit populated per deps/luajit/README.md - external
# dependency this repo doesn't vendor, so this target will not link
# until lua51.lib/headers are there.
add_executable(AnimusLuaHost
    src/lua/lua_main.cpp
    src/lua/lua_host.cpp
    src/lua/lua_host.hpp
    src/lua/lua_bindings.cpp
    src/lua/lua_bindings.hpp
    src/lua/lua_event_loop.cpp
    src/lua/lua_event_loop.hpp
    src/dll/animus_client.cpp
)
target_include_directories(AnimusLuaHost PRIVATE deps/luajit/include)
target_link_directories(AnimusLuaHost PRIVATE deps/luajit/lib)
target_link_libraries(AnimusLuaHost PRIVATE lua51)

# Also needs deps/luajit, same as AnimusLuaHost - tui_commands.cpp loads
# plugins through the same LuaHost/LuaEventLoop. Not in Animus.sln: the
# hand-maintained .vcxproj files build with ExceptionHandling=false and
# use no STL at all (confirmed - animus_cli.cpp/animus_client.cpp use
# neither); tui_commands.cpp/tui_policy.cpp use std::string/vector/map
# throughout. Staying a premake/CMake-only target avoids both rewriting
# this in C-style and quietly breaking that house convention.
add_executable(AnimusTui
    src/tui/tui_main.cpp
    src/tui/tui_startup.cpp
    src/tui/tui_startup.hpp
    src/tui/tui_render.cpp
    src/tui/tui_render.hpp
    src/tui/tui_policy.cpp
    src/tui/tui_policy.hpp
    src/tui/tui_commands.cpp
    src/tui/tui_commands.hpp
    src/tui/tui_dll_inject.cpp
    src/tui/tui_dll_inject.hpp
    src/lua/lua_host.cpp
    src/lua/lua_host.hpp
    src/lua/lua_bindings.cpp
    src/lua/lua_bindings.hpp
    src/lua/lua_event_loop.cpp
    src/lua/lua_event_loop.hpp
    src/dll/animus_client.cpp
)
target_include_directories(AnimusTui PRIVATE deps/luajit/include)
target_link_directories(AnimusTui PRIVATE deps/luajit/lib)
target_link_libraries(AnimusTui PRIVATE lua51 advapi32)
