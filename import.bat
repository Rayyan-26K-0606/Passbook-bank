@echo off
cd /d "%~dp0"
gcc -O2 -D__USE_MINGW_ANSI_STDIO=1 import_old.c bank.c -o import_old.exe || (echo Build failed. & pause & exit /b 1)
import_old.exe old_data
pause
