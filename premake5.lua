-- Alternate build for the user-mode pieces (AnimusDll, AnimusCli, the
-- gdb/trace tools) via premake5 instead of hand-maintaining a .vcxproj
-- per VS version. Generates whichever VS action premake5 itself
-- supports - `premake5 vs2019`, `vs2022`, `vs2026` if that action exists
-- in the premake5 build you're running (newer VS actions land in
-- premake releases some months after the VS release itself; not
-- verified against vs2026 specifically, since nothing here builds or
-- runs premake in this environment).
--
-- Animus.sys (src/driver/Animus.vcxproj) is NOT a premake/CMake target.
-- A WDK driver pulls in WDK-specific MSBuild props/targets
-- (<ConfigurationType>Driver</ConfigurationType> and friends) that
-- neither tool reproduces without the WDK's own build integration -
-- the driver stays on the native VS + WDK toolchain by design, not an
-- oversight. See CMakeLists.txt for the same scope note.

workspace "Animus"
    configurations { "Debug", "Release" }
    platforms { "x64" }
    cppdialect "C++17"
    warnings "Extra"       -- premake's Level4 equivalent
    characterset "Unicode"
    systemversion "10.0"

    filter "configurations:Debug"
        symbols "On"
        defines { "_DEBUG" }
    filter "configurations:Release"
        optimize "On"
        defines { "NDEBUG" }
    filter {}

project "AnimusDll"
    kind "SharedLib"
    language "C++"
    location "build/AnimusDll"
    targetdir "build/bin/%{cfg.buildcfg}"
    files { "src/dll/animus_client.cpp", "src/dll/animus_client.hpp" }
    defines { "ANIMUS_DLL_EXPORT" }

project "AnimusCli"
    kind "ConsoleApp"
    language "C++"
    location "build/AnimusCli"
    targetdir "build/bin/%{cfg.buildcfg}"
    files { "src/dll/animus_cli.cpp", "src/dll/animus_client.cpp" }

-- Not part of the hand-maintained Animus.sln yet (see src/gdb's own
-- note on .vcxproj GUID registration) - premake doesn't have that
-- problem, so it gets wired up for real here.
project "AnimusGdbStub"
    kind "ConsoleApp"
    language "C++"
    location "build/AnimusGdbStub"
    targetdir "build/bin/%{cfg.buildcfg}"
    files {
        "src/gdb/gdb_main.cpp",
        "src/gdb/gdb_server.cpp", "src/gdb/gdb_server.hpp",
        "src/gdb/gdb_dispatch.cpp", "src/gdb/gdb_dispatch.hpp",
        "src/gdb/gdb_target_xml.hpp",
        "src/dll/animus_client.cpp",
    }
    links { "ws2_32" }

project "AnimusTraceTools"
    kind "StaticLib"
    language "C++"
    location "build/AnimusTraceTools"
    targetdir "build/bin/%{cfg.buildcfg}"
    files { "src/trace/tenet_export.cpp", "src/trace/tenet_export.hpp" }

-- Needs deps/luajit populated per deps/luajit/README.md - that's an
-- external dependency this repo doesn't vendor, so this target will not
-- link until you've put lua51.lib/headers there yourself.
project "AnimusLuaHost"
    kind "ConsoleApp"
    language "C++"
    location "build/AnimusLuaHost"
    targetdir "build/bin/%{cfg.buildcfg}"
    files {
        "src/lua/lua_main.cpp",
        "src/lua/lua_host.cpp", "src/lua/lua_host.hpp",
        "src/lua/lua_bindings.cpp", "src/lua/lua_bindings.hpp",
        "src/lua/lua_event_loop.cpp", "src/lua/lua_event_loop.hpp",
        "src/dll/animus_client.cpp",
    }
    includedirs { "deps/luajit/include" }
    libdirs { "deps/luajit/lib" }
    links { "lua51" }
