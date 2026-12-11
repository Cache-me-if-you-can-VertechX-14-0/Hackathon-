@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto :ready
set "PY="
where py >nul 2>nul
if errorlevel 1 goto :fallback
for %%V in (3.13 3.12 3.11) do (
  if not defined PY (
    py -%%V -c "import sys; assert sys.version_info.releaselevel == 'final'" >nul 2>nul
    if not errorlevel 1 set "PY=py -%%V"
  )
)
if defined PY goto :create
:fallback
where python >nul 2>nul
if errorlevel 1 goto :missing
python -c "import sys; assert (3,11) <= sys.version_info[:2] <= (3,13) and sys.version_info.releaselevel == 'final'" >nul 2>nul
if errorlevel 1 goto :missing
set "PY=python"
:create
%PY% -m venv .venv
if errorlevel 1 goto :fail
:ready
".venv\Scripts\python.exe" -c "import sys; assert (3,11) <= sys.version_info[:2] <= (3,13) and sys.version_info.releaselevel == 'final'" >nul 2>nul
if errorlevel 1 goto :missing
".venv\Scripts\python.exe" -c "from importlib.metadata import version; v=tuple(int(x) for x in version('Flask').split('.')); assert (3,1,2) <= v < (4,); v=tuple(int(x) for x in version('cryptography').split('.')); assert (46,) <= v < (47,); v=tuple(int(x) for x in version('pypdf').split('.')); assert (6,2) <= v < (7,)" >nul 2>nul
if not errorlevel 1 goto :launch
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :fail
:launch
echo Starting GHOST PAPER. Keep this window open.
".venv\Scripts\python.exe" -m ghostpaper --quick-demo %*
if errorlevel 1 goto :fail
exit /b 0
:missing
echo Install a stable Python 3.11, 3.12 or 3.13 using your approved installation method.
echo If .venv uses an unsupported version, use a fresh extraction folder.
:fail
echo Setup or execution failed. Read the message above and README.md.
pause
exit /b 1
