# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_all

datas = [
    ('NetBaseline/logo', 'NetBaseline/logo'),
    ('NetBaseline/logo', 'logo'),
]
if os.path.exists('venv/cache/mac-vendors.txt'):
    datas.append(('venv/cache/mac-vendors.txt', 'cache'))
binaries = []
hiddenimports = [
    'version',
    'translator',
    'scoring',
    'baseline',
    'scanner',
    'report',
    'exporters',
    'ui',
    'ui.theme',
    'ui.cards',
    'ui.dialogs',
    'ui.diff_view',
    'ui.history_view',
    'ui.settings_view',
    'PIL._tkinter_finder',
]

for pkg in ('customtkinter', 'scapy', 'reportlab', 'smb', 'pysmb'):
    tmp_ret = collect_all(pkg)
    datas += tmp_ret[0]
    binaries += tmp_ret[1]
    hiddenimports += tmp_ret[2]

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='NetBaseline',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
    icon=['NetBaseline/logo/NetBaseline.ico'],
)
