# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building standalone VIPER executables."""

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        (str(ROOT / "dashboard" / "templates"), "dashboard/templates"),
        (str(ROOT / "dashboard" / "static"), "dashboard/static"),
        (str(ROOT / "config" / "config.example.yaml"), "config"),
    ],
    hiddenimports=[
        "waitress",
        "flask_sock",
        "yaml",
        "scapy.all",
        "scapy.layers.inet",
        "scapy.layers.inet6",
        "scapy.layers.l2",
        "matplotlib.backends.backend_agg",
        "dashboard.app",
        "dashboard.server",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "pip_audit"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="viper",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="viper",
)
