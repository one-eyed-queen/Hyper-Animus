@echo off
rem SPDX-License-Identifier: MIT
rem Build Animus.sys. Usage: build.bat [Debug|Release]  (default Debug)
rem Run from a "Developer Command Prompt for VS 2022" (so msbuild is on PATH).
setlocal
set CFG=%1
if "%CFG%"=="" set CFG=Debug

where msbuild >nul 2>&1
if errorlevel 1 (
  echo [build] msbuild not found on PATH.
  echo         Open "x64 Native Tools Command Prompt for VS 2022" ^(or run vcvars64.bat^),
  echo         then re-run this script.
  exit /b 1
)

pushd "%~dp0.."
echo [build] Configuration=%CFG% Platform=x64
msbuild Animus.sln /p:Configuration=%CFG% /p:Platform=x64 /m /nologo
set ERR=%ERRORLEVEL%
popd

if "%ERR%"=="0" (
  echo [build] OK. Output under: x64\%CFG%\Animus\Animus.sys
) else (
  echo [build] FAILED with code %ERR%.
)
exit /b %ERR%
