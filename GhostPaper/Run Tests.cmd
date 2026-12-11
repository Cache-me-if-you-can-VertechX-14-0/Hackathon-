@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
 echo Run Start GhostPaper.cmd once to install dependencies.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" -m unittest discover -s tests -v
pause
