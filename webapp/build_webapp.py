#!/usr/bin/env python3
"""Build self-contained CTQuery WebApp HTML from webapp/src/."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

WEBAPP_ROOT = Path(__file__).resolve().parent
REPO_ROOT = WEBAPP_ROOT.parent
SRC_DIR = WEBAPP_ROOT / "src"
DEFAULT_OUT = WEBAPP_ROOT / "dist" / "index.html"


def resolve_version(explicit: str | None) -> str:
    raw = (explicit or os.environ.get("CTQ_VERSION") or "").strip()
    if not raw:
        for cmd in (
            ["git", "describe", "--tags", "--exact-match"],
            ["git", "describe", "--tags", "--always", "--dirty"],
        ):
            try:
                res = subprocess.run(
                    cmd,
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                if res.stdout.strip():
                    raw = res.stdout.strip()
                    break
            except Exception:
                continue
    if not raw:
        raw = "0.0.0-dev"
    return raw.lstrip("vV")


def format_version_label(version: str) -> str:
    if re.match(r"^\d+\.\d+\.\d+", version):
        return f"v{version}"
    if version.startswith("commit "):
        return version
    return f"commit {version}"


def build_html(version: str) -> str:
    tmpl = (SRC_DIR / "index.template.html").read_text(encoding="utf-8")
    css = (SRC_DIR / "styles.css").read_text(encoding="utf-8").rstrip()
    zstd_js = (SRC_DIR / "zstd_dec.js").read_text(encoding="utf-8").rstrip()
    app_js = (SRC_DIR / "app.js").read_text(encoding="utf-8").rstrip()
    ct_logs = json.loads((SRC_DIR / "ct_logs.json").read_text(encoding="utf-8"))
    known_cas = json.loads((SRC_DIR / "known_cas.json").read_text(encoding="utf-8"))
    version_label = format_version_label(version)

    app_js = (
        app_js
        .replace("__CT_LOGS_JSON__", json.dumps(ct_logs, ensure_ascii=False, separators=(",", ":")))
        .replace("__KNOWN_CAS_JSON__", json.dumps(known_cas, ensure_ascii=False, separators=(",", ":")))
    )

    html = (
        tmpl
        .replace("__CTQ_VERSION_LABEL__", version_label)
        .replace("__CTQ_VERSION__", version)
        .replace("/*__INLINE_STYLES_CSS__*/", css)
        .replace("/*__INLINE_ZSTD_DEC_JS__*/", zstd_js)
        .replace("/*__INLINE_APP_JS__*/", app_js)
    )

    low = html.lower()
    checks = [
        ("<script src=" not in low and "<link " not in low, "External script or stylesheet tag detected"),
        ("jsdelivr" not in low and "unpkg" not in low and "cdnjs" not in low, "External CDN URL detected"),
        ("__ctq_version" not in low, "Unreplaced __CTQ_VERSION__ placeholder detected"),
        ("__ct_logs_json__" not in low and "__known_cas_json__" not in low, "Unreplaced JSON placeholder detected"),
        (not re.search(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]", html), "Non-English CJK text detected"),
    ]
    for ok, msg in checks:
        if not ok:
            raise RuntimeError(msg)

    return html


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Build self-contained CTQuery WebApp HTML")
    parser.add_argument("-o", "--out", type=Path, default=DEFAULT_OUT, help="Output HTML file path")
    parser.add_argument("--version", default=None, help="Explicit version string (overrides git tag)")
    parser.add_argument("--nojekyll", action="store_true", help="Write .nojekyll next to output file (for GitHub Pages)")
    args = parser.parse_args(argv)

    version = resolve_version(args.version)
    html = build_html(version)

    out_path = args.out.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")

    if args.nojekyll:
        (out_path.parent / ".nojekyll").write_text("", encoding="utf-8")

    size_kib = out_path.stat().st_size / 1024.0
    print(f"Built {out_path} ({format_version_label(version)}, {size_kib:.1f} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
