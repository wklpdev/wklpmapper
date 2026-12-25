@echo off
setlocal enabledelayedexpansion
title PocDriver - Build

echo [*] Initialisation de Visual Studio...
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul

echo [*] Configuration des chemins WDK...
set "WDK_INC=C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0"
set "WDK_LIB=C:\Program Files (x86)\Windows Kits\10\Lib\10.0.28000.0\km\x64"
set "INCLUDE=%WDK_INC%\km;%WDK_INC%\shared;%WDK_INC%\ucrt;%INCLUDE%"
set "LIB=%WDK_LIB%;%LIB%"

echo [*] Nettoyage...
del /q *.obj 2>nul
del /q *.sys 2>nul

echo [*] Compilation...
cl.exe /nologo /GS- /Gs9999999 /Zl /c /O2 /std:c++17 /D_AMD64_ /DNDEBUG /D_KERNEL_MODE /I"%WDK_INC%\km" /I"%WDK_INC%\shared" /Fo"PocDriver.obj" "PocDriver.c"
if %errorlevel% neq 0 ( echo [!] Echec compilation & pause & exit /b 1 )

echo [*] Link...
link.exe /nologo /DLL /DRIVER /ENTRY:DriverEntry /SUBSYSTEM:NATIVE /NODEFAULTLIB /OUT:PocDriver.sys PocDriver.obj ntoskrnl.lib wdm.lib BufferOverflowK.lib

if %errorlevel% neq 0 ( echo [!] Echec link & pause & exit /b 1 )

echo.
echo [+] PocDriver.sys pret
dir PocDriver.sys
pause
