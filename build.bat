@echo off
REM ---------------------------------------------------------------------------
REM OliveFS -- MSVC build script (C++20, standard library only).
REM
REM   build.bat          build and run the correctness tests
REM   build.bat bench    build the benchmark only
REM   build.bat all      build everything
REM
REM No third-party dependencies: BLAKE2b and AES-128-CTR are implemented in
REM src\crypto.cpp.
REM ---------------------------------------------------------------------------

setlocal

set VCVARS="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist %VCVARS% set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist %VCVARS% (
    echo Could not locate vcvars64.bat. Edit VCVARS in this script.
    exit /b 1
)
call %VCVARS% >nul 2>&1

set CXXFLAGS=/nologo /std:c++20 /EHsc /O2 /W3 /permissive-
set SRCS=src\crypto.cpp src\oram.cpp src\olivefs.cpp

if not exist build mkdir build

if "%1"=="bench" goto bench

echo Building tests...
cl %CXXFLAGS% /Fe:build\test.exe %SRCS% tests\test.cpp
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)
echo.
echo Running tests...
echo.
build\test.exe
exit /b %errorlevel%

:bench
echo Building benchmark...
cl %CXXFLAGS% /Fe:build\bench.exe %SRCS% bench\bench.cpp
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)
echo Built build\bench.exe
exit /b 0
