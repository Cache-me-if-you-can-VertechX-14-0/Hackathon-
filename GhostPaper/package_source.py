"""Create a source-only handover ZIP; never include runtime keys or data."""
import argparse
import zipfile
from pathlib import Path

parser=argparse.ArgumentParser()
parser.add_argument('--output',required=True)
args=parser.parse_args()
base=Path(__file__).resolve().parent
output=Path(args.output).resolve()
if output.exists():raise SystemExit('Refusing to overwrite an existing ZIP; choose another output name.')
allowed_files=['README.md','START_HERE.html','requirements.txt','Start GhostPaper.cmd','Run Tests.cmd','start.ps1','package_source.py','.gitignore','requirements-desktop.txt','Build Desktop App.cmd']
allowed_dirs=['ghostpaper','tests','docs','packaging','.github']
files=[base/name for name in allowed_files if (base/name).is_file()]
for directory in allowed_dirs:
    files.extend(p for p in (base/directory).rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix not in ('.pyc','.pyo'))
output.parent.mkdir(parents=True,exist_ok=True)
with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
    for path in sorted(set(files)):archive.write(path,'GhostPaper/'+path.relative_to(base).as_posix())
print('Source-only ZIP:',output)
print('Files:',len(set(files)),'Bytes:',output.stat().st_size)
print('Review source changes before sharing. Runtime directories and credentials excluded.')
