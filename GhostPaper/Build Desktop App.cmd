@echo off
setlocal
cd /d "%~dp0"
if not exist "ghostpaper\core.py" goto :incomplete
if not exist "ghostpaper\index.html" goto :incomplete
rem Builds dist\GhostPaper\GhostPaper.exe (needs Python 3.11-3.13 and internet once).
if not exist ".venv-build\Scripts\python.exe" (
  where py >nul 2>nul && (py -3.12 -m venv .venv-build || py -3.13 -m venv .venv-build || py -3.11 -m venv .venv-build) || python -m venv .venv-build
)
if errorlevel 1 goto :fail
".venv-build\Scripts\python.exe" -m pip install -r requirements-desktop.txt || goto :fail

tasklist /FI "IMAGENAME eq GhostPaper.exe" 2>nul | find /I "GhostPaper.exe" >nul
if not errorlevel 1 (
  echo GhostPaper.exe is still running. Close the app, then run this build again.
  goto :fail
)

rem Keep PyInstaller's scratch folder out of OneDrive. OneDrive/antivirus can hold
rem files under build\ghostpaper\localpycs and make PyInstaller fail with WinError 5.
set "GPBUILD=%LOCALAPPDATA%\GhostPaper-build"
if not defined LOCALAPPDATA set "GPBUILD=%TEMP%\GhostPaper-build"
if exist "%GPBUILD%" rmdir /s /q "%GPBUILD%" 2>nul
if exist build rmdir /s /q build 2>nul

rem The app keeps its workspace and WebView2 cache in dist\GhostPaper\runtime.
rem Move it aside so PyInstaller can replace the program without deleting (or
rem failing on) the candidate data and locked browser cache, then put it back.
set "GPRUNTIME="
if exist "dist\GhostPaper\runtime" (
  set "GPRUNTIME=1"
  if exist "dist\GhostPaper-runtime" rmdir /s /q "dist\GhostPaper-runtime" 2>nul
  move "dist\GhostPaper\runtime" "dist\GhostPaper-runtime" >nul || goto :fail
)

rem OneDrive marks some folders read-only; PyInstaller's own delete then fails with
rem WinError 5. Clear the attribute and remove the old output before building.
".venv-build\Scripts\python.exe" -c "import os,stat,shutil,sys; p=sys.argv[1]; os.path.isdir(p) and [os.chmod(os.path.join(r,n),stat.S_IWRITE) for r,ds,fs in os.walk(p) for n in ds+fs]; os.path.isdir(p) and os.chmod(p,stat.S_IWRITE); shutil.rmtree(p,ignore_errors=True)" "dist\GhostPaper"
".venv-build\Scripts\python.exe" -c "import os,stat,shutil,sys; p=sys.argv[1]; os.path.isdir(p) and [os.chmod(os.path.join(r,n),stat.S_IWRITE) for r,ds,fs in os.walk(p) for n in ds+fs]; os.path.isdir(p) and os.chmod(p,stat.S_IWRITE); shutil.rmtree(p,ignore_errors=True)" "build"
if exist "dist\GhostPaper" (
  echo Could not remove the old dist\GhostPaper folder. Close GhostPaper.exe and any
  echo Edge WebView2 window opened by it, pause OneDrive sync, then run this again.
  goto :buildfail
)

".venv-build\Scripts\python.exe" -m PyInstaller packaging\ghostpaper.spec --noconfirm --clean --workpath "%GPBUILD%" || goto :buildfail
if defined GPRUNTIME (
  if exist "dist\GhostPaper\runtime" rmdir /s /q "dist\GhostPaper\runtime" 2>nul
  if exist "dist\GhostPaper-runtime" move "dist\GhostPaper-runtime" "dist\GhostPaper\runtime" >nul
)
echo.
echo Built: %CD%\dist\GhostPaper\GhostPaper.exe
where iscc >nul 2>nul && (iscc packaging\installer.iss && echo Installer: %CD%\dist\GhostPaper-Setup.exe) || echo Optional: install Inno Setup 6 and re-run to also create GhostPaper-Setup.exe
pause
exit /b 0
:buildfail
if defined GPRUNTIME if exist "dist\GhostPaper-runtime" move "dist\GhostPaper-runtime" "dist\GhostPaper\runtime" >nul 2>nul
goto :fail
:incomplete
echo This folder is missing the original GhostPaper files (ghostpaper\core.py, index.html ...).
echo Use GhostPaper_Desktop_FULL.zip, or copy the overlay ZIP over your complete project folder.
pause
exit /b 1
:fail
echo Build failed. Read the messages above.
echo If the message mentions Access denied or WinError 5, close any running
echo GhostPaper.exe window, pause OneDrive sync for a minute, then run this again.
pause
exit /b 1
