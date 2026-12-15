#!/usr/bin/env python3
"""Builds the lean11 project page into a folder: fills in version, download links and SHA-256 values of the
latest GitHub release and copies the screenshots from docs/media.

usage: site/build.py [OUT]   (default: _site)
env:   GITHUB_REPOSITORY (default solisinvictum/lean11), SITE_URL, GITHUB_TOKEN (optional, avoids rate limits),
       RELEASE_JSON (optional: a saved release object instead of asking the API, for offline tests)
"""
import json
import os
import re
import shutil
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = os.environ.get("GITHUB_REPOSITORY", "solisinvictum/lean11")
OWNER, NAME = REPO.split("/")
SITE_URL = os.environ.get("SITE_URL", f"https://{OWNER.lower()}.github.io/{NAME}/")
SYSTEMS = {"linux": "-linux-x86_64.tar.gz", "macos": "-macos-arm64.tar.gz", "windows": "-windows-x64.zip"}
MEDIA = ["lean11-demo.gif", "components.png", "privacy.png", "custom.png", "software.png", "review.png", "build.png"]


def get(url, api=False):
    headers = {"User-Agent": "lean11-site"}
    token = os.environ.get("GITHUB_TOKEN")
    if api:
        headers["Accept"] = "application/vnd.github+json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return r.read()


def release():
    if os.environ.get("RELEASE_JSON"):
        return json.loads(Path(os.environ["RELEASE_JSON"]).read_text())
    return json.loads(get(f"https://api.github.com/repos/{REPO}/releases/latest", api=True))


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "_site")
    rel = release()
    version = rel["tag_name"].lstrip("v")
    assets = {a["name"]: a["browser_download_url"] for a in rel["assets"]}
    values = {
        "VERSION": version,
        "DATE": rel["published_at"][:10],
        "RELEASE_URL": rel["html_url"],
        "REPO_URL": f"https://github.com/{REPO}",
        "SITE_URL": SITE_URL,
    }
    for key, suffix in SYSTEMS.items():
        name = next((n for n in assets if n.endswith(suffix)), None)
        if not name or name + ".sha256" not in assets:
            sys.exit(f"release {rel['tag_name']} has no {suffix} archive with a .sha256 file")
        sha = get(assets[name + ".sha256"]).decode().split()[0].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            sys.exit(f"{name}.sha256 does not hold a SHA-256 value")
        values[f"{key.upper()}_FILE"] = name
        values[f"{key.upper()}_URL"] = assets[name]
        values[f"{key.upper()}_SHA"] = sha

    page = (HERE / "index.html").read_text()
    page = re.sub(r"\{\{([A-Z_]+)\}\}", lambda m: values[m.group(1)], page)

    if out.exists():
        shutil.rmtree(out)
    (out / "media").mkdir(parents=True)
    (out / "index.html").write_text(page)
    for f in ["style.css", "logo.svg"]:
        shutil.copy2(HERE / f, out / f)
    for f in MEDIA:
        shutil.copy2(ROOT / "docs" / "media" / f, out / "media" / f)
    (out / ".nojekyll").write_text("")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}sitemap.xml\n")
    (out / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{SITE_URL}</loc><lastmod>{values['DATE']}</lastmod></url>\n</urlset>\n"
    )
    print(f"site for {rel['tag_name']} written to {out}")


if __name__ == "__main__":
    main()
