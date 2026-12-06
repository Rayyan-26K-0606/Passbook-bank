@echo off
cd /d "%~dp0"
gcc -O2 -D__USE_MINGW_ANSI_STDIO=1 server.c bank.c -o bank_web.exe -lws2_32 || (echo Build failed. & pause & exit /b 1)
bank_web.exe network
pause
