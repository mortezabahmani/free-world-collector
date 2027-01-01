"""Canonical proxy model shared by parsers, renderers and tests."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import json


@dataclass(frozen=True)
class Proxy:
    protocol: str
    server: str
    port: int
    credential: str
    security: str = "none"       # none | tls | reality
    sni: str = ""
    network: str = "tcp"         # tcp | ws | grpc | xhttp
    path: str = ""
    host: str = ""
    service_name: str = ""
    flow: str = ""
    pbk: str = ""
    sid: str = ""
    fp: str = ""
    alpn: str = ""
    mode: str = ""
    cipher: str = ""
    alter_id: int = 0
    name: str = ""

    def canonical_key(self) -> str:
        data = asdict(self)
        data.pop("name", None)
        raw = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def short_id(self) -> str:
        return self.canonical_key()[:8]

    def named(self) -> "Proxy":
        if self.name:
            return self
        return replace(self, name=f"fw-{self.protocol}-{self.short_id()}")

    @property
    def host_key(self) -> str:
        return self.server.lower()

    @property
    def endpoint(self) -> str:
        return f"{self.server}:{self.port}"
