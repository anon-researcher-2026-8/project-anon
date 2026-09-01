@echo off
REM Build OliveFS interactive shell
setlocal
set VCVARS="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist %VCVARS% set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist %VCVARS% (
    echo Could not locate vcvars64.bat
    exit /b 1
)
call %VCVARS% >nul 2>&1
set CXXFLAGS=/nologo /std:c++20 /EHsc /O2 /W3 /permissive-
set SRCS=src\crypto.cpp src\oram.cpp src\olivefs.cpp
if not exist build mkdir build
echo Building OliveFS shell...
cl %CXXFLAGS% /Fe:build\shell.exe %SRCS% shell\shell.cpp
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)
echo Built build\shell.exe
exit /b 0