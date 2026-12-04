@echo off
rem SPDX-License-Identifier: MIT
rem Install + start the Animus service. Run as Administrator.
rem needs test-signing on unless the .sys is properly signed
rem Usage: load.bat [path-to-Animus.sys]   (defaults to the Debug build output)
setlocal
set SYS=%~1
if "%SYS%"=="" set SYS=%~dp0..\x64\Debug\Animus\Animus.sys

if not exist "%SYS%" (
  echo [load] Driver not found: %SYS%
  echo        Build it first ^(scripts\build.bat^) or pass the path explicitly.
  exit /b 1
)

rem SCM needs an absolute path.
for %%I in ("%SYS%") do set SYS=%%~fI

echo [load] Creating service from: %SYS%
sc create Animus type= kernel start= demand binPath= "%SYS%"
echo [load] Starting service...
sc start Animus
echo [load] If start failed with 3224698910 / "A hypervisor feature is not
echo        available", disable Core Isolation / VBS.
echo [load] Watch logs: DbgView (Capture ^> Capture Kernel) or WinDbg; filter [Animus].
