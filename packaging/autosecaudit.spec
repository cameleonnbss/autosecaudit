# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec — standalone, one-file AutoSecAudit executable.

Build from the repository root:

    pyinstaller packaging/autosecaudit.spec --clean --noconfirm

Output:

    dist/AutoSecAudit.exe      (Windows)
    dist/AutoSecAudit          (Linux / macOS)

Everything the tool needs at runtime is inside the single file: the Python
runtime, requests, urllib3, PyYAML, Jinja2, dnspython, colorama,
``config.yaml``, ``config/rules.yaml`` and the whole ``wordlists`` tree.
Writable state (``authorizations/``, ``logs/``, ``reports/``) is created next
to the executable at run time — see ``modules/paths.py``.
"""
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, os.pardir))

datas = [
    (os.path.join(ROOT, "config.yaml"), "."),
    (os.path.join(ROOT, "config"), "config"),
    (os.path.join(ROOT, "wordlists"), "wordlists"),
    (os.path.join(ROOT, "LICENSE"), "."),
    (os.path.join(ROOT, "DISCLAIMER.md"), "."),
]

# Optional imports guarded by try/except are invisible to the static analyser.
hiddenimports = [
    "dns.resolver",
    "dns.rdatatype",
    "dns.rdataclass",
    "yaml",
    "requests",
    "jinja2",
    "colorama",
]

a = Analysis(
    [os.path.join(ROOT, "autosecaudit.py")],
    pathex=[ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pytest", "pydoc_data"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="AutoSecAudit",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
