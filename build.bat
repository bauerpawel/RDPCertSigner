@echo off
setlocal

set PROJECT=RDPCertSigner.csproj
set OUTPUT=dist
set RID=win-x64

echo ==========================================
echo  RDP2U - Build (single-file, self-contained)
echo ==========================================
echo.

:: Clean previous output
if exist "%OUTPUT%" (
    echo [1/3] Czyszczenie poprzedniego buildu...
    rmdir /s /q "%OUTPUT%"
)

echo [2/3] Przywracanie pakietow...
dotnet restore "%PROJECT%" --runtime %RID%
if errorlevel 1 (
    echo BLAD: dotnet restore nie powiodl sie.
    exit /b 1
)

echo [3/3] Publikowanie aplikacji...
dotnet publish "%PROJECT%" ^
    --configuration Release ^
    --runtime %RID% ^
    --self-contained true ^
    --output "%OUTPUT%" ^
    /p:PublishSingleFile=true ^
    /p:IncludeNativeLibrariesForSelfExtract=true ^
    /p:EnableCompressionInSingleFile=true ^
    /p:DebugType=none ^
    /p:DebugSymbols=false

if errorlevel 1 (
    echo BLAD: Publikowanie nie powiodlo sie.
    exit /b 1
)

echo.
echo ==========================================
echo  Gotowe!
echo ==========================================

endlocal
