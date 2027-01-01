#!/usr/bin/env python3
"""Upload gzipped JSON bundles to Cloudflare KV for the Worker.

Four KV keys (all, country, protocol, both) keep the free plan's 1,000 writes/day
budget comfortable (4 writes per build). Each Worker request reads just one key.
"""

from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, build_opener

ACCOUNT = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
NAMESPACE = os.environ.get("CLOUDFLARE_KV_NAMESPACE_ID", "").strip()
TOKEN = os.environ.get("CLOUDFLARE_KV_TOKEN", "").strip()
MAX_VALUE_BYTES = 20 * 1024 * 1024


def build_bundles(dist_dir: Path) -> dict[str, dict[str, str]]:
    bundles: dict[str, dict[str, str]] = {"all": {}, "country": {}, "protocol": {}, "both": {}}
    for name in ("sub.txt", "clash.yaml"):
        bundles["all"][name] = (dist_dir / name).read_text(encoding="utf-8")
    # The admin page reads its index and metadata from the same all bundle.
    for name in ("groups/all.json", "groups/index.json"):
        path = dist_dir / name
        if path.is_file():
            bundles["all"][name] = path.read_text(encoding="utf-8")
    groups = dist_dir / "groups"
    if not groups.is_dir():
        raise RuntimeError("dist-out/groups directory is missing")
    for path in sorted(groups.iterdir()):
        if not path.is_file() or path.suffix not in (".txt", ".yaml"):
            continue
        if path.name.startswith("country-"):
            bundle = "country"
        elif path.name.startswith("protocol-"):
            bundle = "protocol"
        elif path.name.startswith("both-"):
            bundle = "both"
        else:
            continue
        bundles[bundle][f"groups/{path.name}"] = path.read_text(encoding="utf-8")
    if not bundles["all"]:
        raise RuntimeError("no dist files to upload")
    return bundles


def upload(key: str, payload: bytes) -> None:
    url = (
        "https://api.cloudflare.com/client/v4/accounts/"
        f"{quote(ACCOUNT, safe='')}/storage/kv/namespaces/{quote(NAMESPACE, safe='')}/values/{quote(key, safe='')}"
    )
    req = Request(
        url,
        data=payload,
        method="PUT",
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/octet-stream",
            "User-Agent": "free-world-kv-upload/1.0",
        },
    )
    opener = build_opener()
    try:
        with opener.open(req, timeout=30) as resp:
            body = resp.read()
            data = json.loads(body or b"{}")
            if not data.get("success"):
                raise RuntimeError(f"KV API rejected key {key}: {data.get('errors')}")
    except HTTPError as exc:
        try:
            detail = json.loads(exc.read() or b"{}")
            message = "; ".join(str(e.get("message", "error")) for e in detail.get("errors", []))
        except Exception:  # noqa: BLE001
            message = "upload failed"
        raise RuntimeError(f"KV upload of {key} failed: HTTP {exc.code} {message}") from exc


def main() -> int:
    dist_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "dist-out")
    if not ACCOUNT or not NAMESPACE or not TOKEN:
        print("[kv] CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_KV_NAMESPACE_ID and CLOUDFLARE_KV_TOKEN are required", file=sys.stderr)
        return 1
    try:
        bundles = build_bundles(dist_dir)
        for key in ("all", "country", "protocol", "both"):
            raw = json.dumps(bundles[key], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            packed = gzip.compress(raw, compresslevel=9, mtime=0)
            if len(packed) > MAX_VALUE_BYTES:
                raise RuntimeError(f"bundle {key} is too large for KV ({len(packed)} bytes)")
            upload(key, packed)
            print(f"[kv] {key}: files={len(bundles[key])} json={len(raw)} gzip={len(packed)}", flush=True)
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"[kv] error: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
