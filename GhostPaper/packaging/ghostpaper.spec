# PyInstaller spec. Build from the project root:  pyinstaller packaging/ghostpaper.spec --noconfirm
import sys
from pathlib import Path
root = Path(SPECPATH).parent
icon = root / 'packaging' / 'ghostpaper.ico'

a = Analysis(
    [str(root / 'packaging' / 'entry.py')],
    pathex=[str(root)],
    datas=[(str(root / 'ghostpaper' / 'index.html'), 'ghostpaper'),
           (str(root / 'README.md'), '.'),
           (str(root / 'docs'), 'docs')],
    hiddenimports=['ghostpaper.__main__', 'ghostpaper.core', 'ghostpaper.web', 'ghostpaper.transit',
                   'werkzeug.serving'],
    excludes=['tkinter'],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='GhostPaper',
          console=False, icon=str(icon) if icon.exists() else None)
coll = COLLECT(exe, a.binaries, a.datas, name='GhostPaper')
