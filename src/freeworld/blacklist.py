"""Optional Spamhaus DROP endpoint-IP blocklist check."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import ipaddress
from urllib.request import ProxyHandler, Request, build_opener

DROP_URL = "https://www.spamhaus.org/drop/drop.txt"


@dataclass
class Blocklist:
    ok: bool = False
    entries: int = 0
    error: str = ""
    _v4_starts: tuple[int, ...] = ()
    _v4_ends: tuple[int, ...] = ()
    _v6_starts: tuple[int, ...] = ()
    _v6_ends: tuple[int, ...] = ()

    @classmethod
    def load(cls, url: str = DROP_URL, timeout: float = 20.0) -> "Blocklist":
        try:
            opener = build_opener(ProxyHandler({}))
            req = Request(url, headers={"User-Agent": "free-world-collector/1.0"})
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(4 * 1024 * 1024)
            v4: list[tuple[int, int]] = []
            v6: list[tuple[int, int]] = []
            for line in raw.decode("utf-8", "ignore").splitlines():
                part = line.split(";", 1)[0].strip()
                if not part or part.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(part, strict=False)
                except ValueError:
                    continue
                lo, hi = int(net.network_address), int(net.broadcast_address)
                if net.version == 4:
                    v4.append((lo, hi))
                else:
                    v6.append((lo, hi))
            v4.sort()
            v6.sort()
            return cls(
                ok=True,
                entries=len(v4) + len(v6),
                _v4_starts=tuple(x[0] for x in v4),
                _v4_ends=tuple(x[1] for x in v4),
                _v6_starts=tuple(x[0] for x in v6),
                _v6_ends=tuple(x[1] for x in v6),
            )
        except Exception as exc:  # noqa: BLE001 - optional check
            return cls(ok=False, error=str(exc)[:160])

    @staticmethod
    def _contains(starts: tuple[int, ...], ends: tuple[int, ...], value: int) -> bool:
        if not starts:
            return False
        idx = bisect_right(starts, value) - 1
        return idx >= 0 and value <= ends[idx]

    def contains(self, ip: str | None) -> bool:
        if not self.ok or not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip.strip("[]"))
        except ValueError:
            return False
        if addr.version == 4:
            return self._contains(self._v4_starts, self._v4_ends, int(addr))
        return self._contains(self._v6_starts, self._v6_ends, int(addr))
