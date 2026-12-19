@echo off
setlocal
cd /d "%~dp0"
where dotnet >nul 2>&1
if errorlevel 1 (
 echo ERROR: Install the .NET 8 SDK from https://dotnet.microsoft.com/download/dotnet/8.0
 pause
 exit /b 1
)
echo Cleaning old build output...
if exist "publish" rmdir /s /q "publish"
if exist "bin" rmdir /s /q "bin"
if exist "obj" rmdir /s /q "obj"
echo Restoring dependencies and publishing native SQLite files...
dotnet publish WinPatchMonitor.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o "%~dp0publish"
if errorlevel 1 goto :fail
if not exist "publish\WinPatchMonitor.exe" goto :fail
echo.
echo Build completed. Run publish\WinPatchMonitor.exe
pause
exit /b 0
:fail
echo Build failed. Copy the errors above for troubleshooting.
pause
exit /b 1
