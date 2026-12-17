#!/usr/bin/env python3
"""Build distributable VIPER release bundles and SHA-256 checksums."""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE_DIR = ROOT / "dist" / "release"

QUICKSTART_TEXT = """VIPER Vision - Quick Start
==========================

1. Copy config/config.example.yaml to config/config.yaml.
2. Validate configuration:
     ./viper --config config/config.yaml --dry-run   (Linux/macOS)
     viper.exe --config config\\config.yaml --dry-run (Windows)
3. Start the NIDS sensor (requires root/CAP_NET_RAW on Linux, or Npcap + Administrator on Windows):
     sudo ./viper -i eth0
     viper.exe -i "Ethernet"
4. Start the dashboard in another terminal:
     ./viper --dashboard
     viper.exe --dashboard
   Or preview demo mode without packet capture:
     ./viper --dashboard-demo

Only run VIPER on networks where you have explicit permission to capture traffic.
"""

DOCKER_QUICKSTART_TEXT = """VIPER Vision - Docker Release Bundle
====================================

1. Copy config/config.example.yaml to config/config.yaml.
2. Create empty runtime directories:
     mkdir -p logs captures
3. Export a strong dashboard API key:
     export VIPER_DASHBOARD_API_KEY="replace-with-a-long-random-secret"
4. Pull and start the stack:
     docker compose up -d
5. Open http://127.0.0.1:5000 (or use an SSH tunnel / deploy/nginx.conf.example for remote access).

To preview demo mode without live capture:
     docker compose --profile demo up dashboard-demo
"""


def _platform_tag() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        sys_name = "macos"
    machine = platform.machine().lower()
    arch_map = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}
    return f"{sys_name}-{arch_map.get(machine, machine)}"


def _archive_dir(src_dir: Path, out_base: Path, fmt: str) -> Path:
    out_base.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "zip":
        target = Path(f"{out_base}.zip")
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(src_dir.rglob("*")):
                zf.write(item, item.relative_to(src_dir.parent))
        return target
    target = Path(f"{out_base}.tar.gz")
    with tarfile.open(target, "w:gz") as tf:
        tf.add(src_dir, arcname=src_dir.name)
    return target


def build_docker_bundle(version: str, image: str) -> list[Path]:
    """Package the pre-built Docker Compose release bundle."""
    stage = ROOT / "build" / "docker-bundle" / f"viper-{version}-docker"
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "config").mkdir(parents=True, exist_ok=True)
    (stage / "deploy").mkdir(parents=True, exist_ok=True)
    (stage / "logs").mkdir(parents=True, exist_ok=True)
    (stage / "captures").mkdir(parents=True, exist_ok=True)

    compose_src = (ROOT / "deploy" / "docker-compose.release.yml").read_text(encoding="utf-8")
    compose_rendered = compose_src.replace("ghcr.io/owner/viper:latest", image)
    (stage / "docker-compose.yml").write_text(compose_rendered, encoding="utf-8")
    shutil.copy2(ROOT / "config" / "config.example.yaml", stage / "config" / "config.example.yaml")
    shutil.copy2(ROOT / "deploy" / "nginx.conf.example", stage / "deploy" / "nginx.conf.example")
    (stage / "README-DOCKER.txt").write_text(DOCKER_QUICKSTART_TEXT, encoding="utf-8")

    out_base = RELEASE_DIR / f"viper-{version}-docker-bundle"
    return [
        _archive_dir(stage, out_base, "zip"),
        _archive_dir(stage, out_base, "tar.gz"),
    ]


def build_binary_bundle(version: str) -> Path:
    """Run PyInstaller and package the standalone binary directory."""
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", str(ROOT / "deploy" / "viper.spec")],
        cwd=ROOT,
        check=True,
    )
    built_dir = ROOT / "dist" / "viper"
    if not built_dir.is_dir():
        raise FileNotFoundError(f"Expected PyInstaller output at {built_dir}")

    stage = ROOT / "build" / "binary-bundle" / f"viper-{version}-{_platform_tag()}"
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(built_dir, stage)
    (stage / "config").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "config" / "config.example.yaml", stage / "config" / "config.example.yaml")
    (stage / "README-FIRST.txt").write_text(QUICKSTART_TEXT, encoding="utf-8")

    fmt = "zip" if os.name == "nt" else "tar.gz"
    out_base = RELEASE_DIR / stage.name
    return _archive_dir(stage, out_base, fmt)


def write_checksums(release_dir: Path) -> Path:
    """Write SHA256SUMS.txt for all release artifacts in release_dir."""
    release_dir.mkdir(parents=True, exist_ok=True)
    lines = []
    for artifact in sorted(release_dir.iterdir()):
        if not artifact.is_file() or artifact.name == "SHA256SUMS.txt":
            continue
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        lines.append(f"{digest}  {artifact.name}")
    sums_path = release_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return sums_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build VIPER release bundles")
    parser.add_argument("--version", default="2.0.0", help="Release version tag (without leading v)")
    parser.add_argument("--image", default="ghcr.io/owner/viper:latest", help="Container image for Docker bundle")
    parser.add_argument("--target", choices=["all", "docker", "binary"], default="all")
    args = parser.parse_args()

    version = args.version.lstrip("v")
    created: list[Path] = []
    if args.target in ("all", "docker"):
        created.extend(build_docker_bundle(version, args.image))
    if args.target in ("all", "binary"):
        created.append(build_binary_bundle(version))

    sums = write_checksums(RELEASE_DIR)
    for path in created:
        print(f"Created {path}")
    print(f"Updated {sums}")


if __name__ == "__main__":
    main()
