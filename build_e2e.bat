@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64
cd /d E:\OliveFS\OLiveFS0820\code\olivefs
cl /std:c++20 /O2 /EHsc /Isrc experiments\e2e.cpp src\oram.cpp src\olivefs.cpp src\crypto.cpp /Fe:experiments\e2e.exe /nologo
if errorlevel 1 (echo BUILD FAILED) else (echo BUILT OK)
