@echo off
rem SPDX-License-Identifier: MIT
rem Rebuild + reinstall + restart in one go (iteration loop). Run as Administrator
rem from a VS Developer Command Prompt. Usage: reload.bat [Debug|Release]
setlocal
set CFG=%1
if "%CFG%"=="" set CFG=Debug

call "%~dp0build.bat" %CFG%
if errorlevel 1 exit /b 1

rem Ignore errors from stop/delete if not currently installed.
sc stop Animus  >nul 2>&1
sc delete Animus >nul 2>&1

call "%~dp0load.bat" "%~dp0..\x64\%CFG%\Animus\Animus.sys"
