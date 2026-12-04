@echo off
rem SPDX-License-Identifier: MIT
rem Stop + delete the Animus service. Run as Administrator.
setlocal
echo [unload] Stopping service...
sc stop Animus
echo [unload] Deleting service...
sc delete Animus
echo [unload] Done.
