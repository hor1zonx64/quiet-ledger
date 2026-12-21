@echo off
setlocal
pushd "%~dp0"

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSPATH="
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
)
if not defined VSPATH (
    echo [!] Visual Studio with C++ x64 tools not found.
    popd
    exit /b 1
)

call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo [!] Failed to initialize Visual Studio environment.
    popd
    exit /b 1
)

cl /nologo /c /O1 /GS- /Gs- /Zl /GR- /Gy- /Oi load_payload.c /Fo:load_payload.x64.o
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
