# GhostPaper desktop app (v1.5)

The same Flask server and UI, wrapped in a native window (`ghostpaper/desktop.py`). Exam logic is unchanged.

## Build (Windows)
1. Install Python 3.11–3.13. 2. Double-click **Build Desktop App.cmd** (internet needed once).
3. Output: `dist\GhostPaper\GhostPaper.exe` (portable folder). If Inno Setup 6 is installed, also `dist\GhostPaper-Setup.exe`.
No Windows machine? Push to GitHub and run the **Build desktop app** workflow; download the artifacts.
PyInstaller cannot cross-compile: build the EXE on Windows, the .app on macOS.

The launcher keeps PyInstaller's scratch folder in `%LOCALAPPDATA%\GhostPaper-build` (not inside OneDrive),
clears read-only attributes that OneDrive puts on `dist\GhostPaper`, and moves `dist\GhostPaper\runtime`
aside during the build so candidate data and the WebView2 cache are preserved. If the build still reports
`WinError 5` / Access denied, close `GhostPaper.exe` and any Edge WebView2 window it opened, pause OneDrive
sync for a minute, then run **Build Desktop App.cmd** again.

## Run
| Command | Effect |
|---|---|
| `GhostPaper.exe` | Native window; creates the demo workspace on first run |
| `GhostPaper.exe --kiosk` | Full-screen window, confirm-on-close |
| `GhostPaper.exe --browser` | Use the default browser instead of a window |
| `GhostPaper.exe offline --bundle f.json --code XXXX` | Offline-centre mode in a window |
| `GhostPaper.exe init / benchmark / import-bank ...` | All original CLI commands |

Everything lives in ONE folder (the one containing `GhostPaper.exe`, or the project folder when run from source):
`runtime\` (database, keys, `DEMO_CREDENTIALS.csv`), `runtime-offline\` (offline centre) and `ghostpaper.log`. Menu **Help → Open data folder** opens it. Set `GHOSTPAPER_HOME` to use another folder; if the folder is read-only the app falls back to `%LOCALAPPDATA%\GhostPaper`. Uninstalling does not delete `runtime`.

## Still true (unchanged)
Loopback only, host-clock time authority, demo credentials in a CSV. A native window is **not** a secure exam kiosk: Alt+Tab/Win key still work. Use Safe Exam Browser / managed devices for real exams. Unsigned EXEs trigger Windows SmartScreen; code-signing is needed for distribution. Windows needs the WebView2 runtime (preinstalled on Windows 11 and updated Windows 10).
