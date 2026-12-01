@echo off
REM ---------------------------------------------------------------------------
REM Vault -- MSVC build script (C++20, standard library only).
REM
REM   build.bat          build and run the correctness tests
REM   build.bat bench    build the prototype benchmark
REM   build.bat shell    build the interactive shell
REM   build.bat experiments   build stash, e2e and the two repro drivers
REM   build.bat all      build everything
REM
REM No third-party dependencies in src/: BLAKE2b and AES-128-CTR are implemented
REM in src\crypto.cpp. Only experiments\e2e.cpp links WinHTTP (for the cloud
REM RTT probes) and experiments\remote_store.h uses Winsock (for the loopback
REM object store); both are Windows system libraries.
REM ---------------------------------------------------------------------------

setlocal

REM Locate vcvars64.bat without assuming a Visual Studio version: ask vswhere
REM for the newest installed instance, then fall back to the usual editions.
set VCVARS=
set VSWHERE="%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist %VSWHERE% (
    for /f "usebackq delims=" %%i in (`%VSWHERE% -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set VCVARS="%%i\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" set VCVARS="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS (
    echo Could not locate vcvars64.bat. Set VCVARS in this script.
    exit /b 1
)
call %VCVARS% >nul 2>&1

set CXXFLAGS=/nologo /std:c++20 /EHsc /O2 /W3 /permissive-
set SRCS=src\crypto.cpp src\oram.cpp src\vault.cpp

if not exist build mkdir build

if "%1"=="bench" goto bench
if "%1"=="shell" goto shell
if "%1"=="experiments" goto experiments
if "%1"=="all" goto all

echo Building tests...
cl %CXXFLAGS% /Fe:build\test.exe %SRCS% tests\test.cpp
if errorlevel 1 goto failed
echo.
echo Running tests...
echo.
build\test.exe
exit /b %errorlevel%

:bench
echo Building benchmark...
cl %CXXFLAGS% /Fe:build\bench.exe %SRCS% bench\bench.cpp
if errorlevel 1 goto failed
echo Built build\bench.exe
exit /b 0

:shell
echo Building shell...
cl %CXXFLAGS% /Fe:build\shell.exe %SRCS% shell\shell.cpp
if errorlevel 1 goto failed
echo Built build\shell.exe
exit /b 0

:experiments
echo Building experiments...
cl %CXXFLAGS% /Fe:build\stash.exe experiments\stash.cpp
if errorlevel 1 goto failed
cl %CXXFLAGS% /Fe:build\e2e.exe %SRCS% experiments\e2e.cpp
if errorlevel 1 goto failed
cl %CXXFLAGS% /Fe:build\repro.exe %SRCS% experiments\repro.cpp
if errorlevel 1 goto failed
cl %CXXFLAGS% /Fe:build\repro2.exe %SRCS% experiments\repro2.cpp
if errorlevel 1 goto failed
echo Built build\stash.exe, build\e2e.exe, build\repro.exe, build\repro2.exe
exit /b 0

:all
call %0 bench
if errorlevel 1 goto failed
call %0 shell
if errorlevel 1 goto failed
call %0 experiments
if errorlevel 1 goto failed
call %0
exit /b %errorlevel%

:failed
echo Build failed.
exit /b 1
