"""Source configuration and bounded HTTP fetching."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler

import yaml

from .models import Proxy
from .parse import decode_subscription, parse_entry


@dataclass(frozen=True)
class Source:
    id: str
    url: str
    format: str = "auto"
    enabled: bool = True
    timeout: float = 20.0
    max_bytes: int = 2_000_000
    max_items: int = 1000


@dataclass
class SourceResult:
    source: Source
    ok: bool = False
    status: str = ""
    bytes: int = 0
    detected_format: str = ""
    entries: int = 0
    parsed: list[Proxy] = None  # type: ignore[assignment]
    invalid: int = 0
    error: str = ""

    def __post_init__(self) -> None:
        if self.parsed is None:
            self.parsed = []


def load_sources(path: str | Path) -> list[Source]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        rows: list[Any] = data.get("sources") or []
    elif isinstance(data, list):
        rows = data
    else:
        raise ValueError("sources.yml must contain a sources list")
    sources: list[Source] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        sid = str(row.get("id", "")).strip()
        url = str(row.get("url", "")).strip()
        if not sid or not url or sid in seen:
            raise ValueError(f"invalid or duplicate source id: {sid!r}")
        parsed = urlsplit(url)
        if parsed.scheme not in ("https", "http"):
            raise ValueError(f"source {sid} must use http(s)")
        seen.add(sid)
        sources.append(
            Source(
                id=sid,
                url=url,
                format=str(row.get("format", "auto")).lower(),
                enabled=bool(row.get("enabled", True)),
                timeout=float(row.get("timeout", 20)),
                max_bytes=int(row.get("max_bytes", 2_000_000)),
                max_items=int(row.get("max_items", 1000)),
            )
        )
    return sources


def _fetch_bytes(url: str, timeout: float, max_bytes: int) -> bytes:
    opener = build_opener(ProxyHandler({}))
    req = Request(url, headers={"User-Agent": "free-world-collector/1.0", "Accept": "*/*"})
    with opener.open(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise ValueError(f"HTTP {resp.status}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"response exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)


def fetch_and_parse(source: Source) -> SourceResult:
    result = SourceResult(source=source)
    if not source.enabled:
        result.status = "disabled"
        result.ok = True
        return result
    try:
        raw = _fetch_bytes(source.url, source.timeout, source.max_bytes)
        result.bytes = len(raw)
        entries, detected = decode_subscription(raw, source.format, max_items=source.max_items)
        result.detected_format = detected
        result.entries = len(entries)
        for entry in entries:
            try:
                result.parsed.append(parse_entry(entry))
            except Exception as exc:  # noqa: BLE001 - malformed entries are expected
                result.invalid += 1
                if not result.error and len(result.error) < 160:
                    result.error = f"invalid entry: {str(exc)[:80]}"
        result.ok = len(result.parsed) > 0
        result.status = "ok" if result.ok else "empty"
        if not result.parsed and not result.error:
            result.error = "no supported proxies found"
    except HTTPError as exc:
        result.status = f"http-{exc.code}"
        result.error = f"HTTP {exc.code}"
    except URLError as exc:
        result.status = "network-error"
        result.error = str(exc.reason)[:160]
    except Exception as exc:  # noqa: BLE001
        result.status = "parse-error"
        result.error = str(exc)[:160]
    return result
