"""Build the static VIPER Vision site into dist/site with environment-driven URLs."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
from urllib.parse import urlparse

DEFAULT_SITE_URL = "https://ayaan-22.github.io/VIPER/"
DEFAULT_BASE_PATH = "/VIPER/"
TEXT_FILES = {"index.html", "404.html", "manifest.webmanifest", "robots.txt", "sitemap.xml"}


def load_dotenv(env_path: Path) -> None:
    """Load key=value pairs from .env without overriding existing environment variables."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ and value != "":
            os.environ[key] = value


def normalize_site_url(raw_url: str) -> tuple[str, str]:
    """Normalize a site URL to include scheme, trailing slash, and derived base path."""
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    parsed = urlparse(url)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    if not path.endswith("/"):
        path = f"{path}/"
    normalized = f"{parsed.scheme}://{parsed.netloc}{path}"
    return normalized, path


def resolve_site_url() -> tuple[str, str]:
    """Resolve the target site URL from environment variables without hardcoding hostnames."""
    for var in ("SITE_URL", "VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL", "GITHUB_PAGES_URL"):
        val = os.environ.get(var, "").strip()
        if val:
            return normalize_site_url(val)
    return normalize_site_url(DEFAULT_SITE_URL)


def resolve_lastmod(repo_root: Path) -> str:
    """Return the latest git commit date for site/ in YYYY-MM-DD, or today's UTC date."""
    try:
        out = subprocess.check_output(
            ["git", "log", "-1", "--format=%cs", "--", "site"],
            cwd=repo_root,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", out):
            return out
    except (OSError, subprocess.SubprocessError):
        pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def render_file(name: str, content: str, site_url: str, base_path: str, lastmod: str, is_preview: bool) -> str:
    """Apply URL, base-path, verification, and indexing transformations to a site text file."""
    content = content.replace(DEFAULT_SITE_URL, site_url)

    if name in {"404.html", "manifest.webmanifest"}:
        content = content.replace(DEFAULT_BASE_PATH, base_path)

    if name == "index.html":
        if "GOOGLE_SITE_VERIFICATION" in os.environ:
            token = os.environ["GOOGLE_SITE_VERIFICATION"].strip()
            meta_re = re.compile(r'^[ \t]*<meta name="google-site-verification" content="[^"]*">\r?\n?', re.MULTILINE)
            if token:
                content = meta_re.sub(f'  <meta name="google-site-verification" content="{token}">\n', content)
            else:
                content = meta_re.sub("", content)
        if is_preview:
            content = re.sub(
                r'<meta name="robots" content="[^"]*">',
                '<meta name="robots" content="noindex, nofollow">',
                content,
                count=1,
            )

    if name == "robots.txt" and is_preview:
        content = "User-agent: *\nDisallow: /\n"

    if name == "sitemap.xml":
        content = re.sub(r"<lastmod>\d{4}-\d{2}-\d{2}</lastmod>", f"<lastmod>{lastmod}</lastmod>", content)

    return content


def build_site(source_dir: Path, out_dir: Path, repo_root: Path) -> None:
    """Copy site/ into out_dir while rendering SEO and host-specific configuration."""
    load_dotenv(repo_root / ".env")
    site_url, base_path = resolve_site_url()
    lastmod = resolve_lastmod(repo_root)
    is_preview = os.environ.get("VERCEL_ENV") == "preview" or os.environ.get("NOINDEX", "").lower() in {"1", "true", "yes"}

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    count = 0
    for item in source_dir.rglob("*"):
        rel = item.relative_to(source_dir)
        dest = out_dir / rel
        if item.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if rel.as_posix() in TEXT_FILES:
            rendered = render_file(rel.as_posix(), item.read_text(encoding="utf-8"), site_url, base_path, lastmod, is_preview)
            dest.write_text(rendered, encoding="utf-8")
        else:
            shutil.copy2(item, dest)
        count += 1

    print(f"Built {count} files -> {out_dir} (base_path={base_path}, preview={is_preview})")


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Build static site with environment-driven SEO URLs.")
    parser.add_argument("--source", type=Path, default=repo_root / "site")
    parser.add_argument("--out", type=Path, default=Path(os.environ.get("SITE_OUT_DIR", repo_root / "dist" / "site")))
    args = parser.parse_args()
    build_site(args.source, args.out, repo_root)


if __name__ == "__main__":
    main()
