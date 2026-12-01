@echo off
setlocal
rem ============================================================
rem  RDLink Console - Windows build script
rem
rem  Content is intentionally pure ASCII: it renders identically
rem  under any console codepage (GBK / UTF-8), so no chcp needed.
rem
rem  Usage:
rem    scripts\build.bat                 (build to bin\rdlink-console.exe)
rem    set RDLINK_GO=C:\go\bin\go.exe    (if go is not on PATH)
rem ============================================================

set "ROOT=%~dp0.."
cd /d "%ROOT%" || exit /b 1

rem ---- locate the Go toolchain ----
set "GOEXE=go"
if defined RDLINK_GO set "GOEXE=%RDLINK_GO%"
"%GOEXE%" version >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Go toolchain not found.
  echo         Either add Go's bin directory to PATH,
  echo         or set RDLINK_GO to the full path of go.exe
  exit /b 1
)

rem ---- isolated caches so the user's GOCACHE / GOPATH stay untouched ----
set "GOCACHE=%ROOT%\.gocache\build"
set "GOMODCACHE=%ROOT%\.gomodcache"
if not defined GOPROXY set "GOPROXY=https://proxy.golang.org,direct"
if not defined CGO_ENABLED set "CGO_ENABLED=0"

rem ---- version string ----
set "VERSION=dev"
for /f "delims=" %%i in ('git describe --tags --always --dirty 2^>nul') do set "VERSION=%%i"

echo [1/4] Toolchain
"%GOEXE%" version
echo       GOCACHE=%GOCACHE%
echo       GOMODCACHE=%GOMODCACHE%

echo [2/4] Download dependencies
"%GOEXE%" mod download || exit /b 1

echo [3/4] Format check
"%GOEXE%" vet ./... || exit /b 1

echo [4/4] Build (version=%VERSION%)
if not exist "bin" mkdir "bin"
"%GOEXE%" build -trimpath -ldflags "-s -w -X main.version=%VERSION%" -o "bin\rdlink-console.exe" ./cmd/rdlink-console || exit /b 1

echo.
echo Build OK: %ROOT%\bin\rdlink-console.exe
echo.
echo Next steps:
echo   1) copy deploy\env.example to .env and fill in real values
echo      (RDLINK_CONSOLE_JWT_SECRET and the bootstrap admin are required)
echo   2) bin\rdlink-console.exe -check-config
echo   3) bin\rdlink-console.exe
exit /b 0
