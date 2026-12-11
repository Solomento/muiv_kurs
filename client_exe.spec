import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

root = Path(SPECPATH)
sys.path.insert(0, str(root / "src"))
a = Analysis(
    [str(root / 'tools' / 'client_entry.py')],
    pathex=[str(root / 'src')],
    binaries=[], datas=[],
    hiddenimports=collect_submodules('authsvc.client.forms')
        + ['authsvc.client.dialogs.import_dialog'],
    hookspath=[], hooksconfig={}, runtime_hooks=[],
    excludes=['sqlalchemy', 'psycopg', 'cryptography', 'keyring', 'pytest',
              'authsvc.storage', 'authsvc.adapters', 'authsvc.api',
              'authsvc.launcher', 'authsvc.runsvc'],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name='AuthSvcClient',
          debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
          console=False, disable_windowed_traceback=False)
