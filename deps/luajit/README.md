# LuaJIT dependency

`src/lua/` is written against the plain Lua 5.1 C API (`lua.h`,
`lauxlib.h`, `lualib.h`) that LuaJIT implements as a superset of. Nothing
in this repo vendors LuaJIT's source or a prebuilt binary - that's a real
external dependency you bring yourself:

1. Build or download LuaJIT 2.1 for x64 Windows (MSVC build: `msvcbuild.bat`
   in the LuaJIT source tree, from an x64 Native Tools Command Prompt).
2. Put the three headers above in `deps/luajit/include/`.
3. Put `lua51.lib` (the import lib LuaJIT's MSVC build produces) in
   `deps/luajit/lib/`, and `lua51.dll` next to whatever links it at
   runtime.

`src/lua/*.vcxproj` (not added yet) would reference these paths once
that project is wired into `Animus.sln` - for now, build via
`premake5`/`CMakeLists.txt` instead (see `AnimusLuaHost`).
