@echo off
setlocal

set PROJECT=RDPCertSigner.csproj
set OUTPUT=dist
set RID=win-x64

:: Wspolne parametry publikacji (single-file)
set COMMON=--configuration Release --runtime %RID% /p:PublishSingleFile=true /p:DebugType=none /p:DebugSymbols=false

echo ==========================================
echo  RDP2U - Build (single-file)
echo   %OUTPUT%\self-contained       - z wbudowanym .NET
echo   %OUTPUT%\framework-dependent  - wymaga .NET 10 Desktop Runtime
echo ==========================================
echo.

:: Clean previous output
if exist "%OUTPUT%" (
    echo [1/4] Czyszczenie poprzedniego buildu...
    rmdir /s /q "%OUTPUT%"
)

echo [2/4] Przywracanie pakietow...
dotnet restore "%PROJECT%" --runtime %RID%
if errorlevel 1 (
    echo BLAD: dotnet restore nie powiodl sie.
    exit /b 1
)

echo [3/4] Publikowanie wersji self-contained...
dotnet publish "%PROJECT%" %COMMON% ^
    --self-contained true ^
    --output "%OUTPUT%\self-contained" ^
    /p:IncludeNativeLibrariesForSelfExtract=true ^
    /p:EnableCompressionInSingleFile=true

if errorlevel 1 (
    echo BLAD: Publikowanie self-contained nie powiodlo sie.
    exit /b 1
)

:: Kompresja single-file jest wspierana tylko dla self-contained
echo [4/4] Publikowanie wersji framework-dependent...
dotnet publish "%PROJECT%" %COMMON% ^
    --self-contained false ^
    --output "%OUTPUT%\framework-dependent"

if errorlevel 1 (
    echo BLAD: Publikowanie framework-dependent nie powiodlo sie.
    exit /b 1
)

echo.
echo ==========================================
echo  Gotowe!
echo ==========================================

endlocal
