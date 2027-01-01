"""Optional IPv4 ASN/country lookup and DNS resolution.

The IP-to-ASN table comes from iptoasn.com and carries the country code too. If it
cannot be fetched, ASN/country caps fall back to unknown (XX) and still work.
"""

from __future__ import annotations

from dataclasses import dataclass
import gzip
import ipaddress
import socket
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from urllib.request import ProxyHandler, Request, build_opener

IP2ASN_V4_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"


@dataclass(frozen=True)
class HostInfo:
    asn: str | None = None
    country: str | None = None
    ipv4: str | None = None


class AsnDB:
    def __init__(self) -> None:
        self._starts: list[int] = []
        self._ends: list[int] = []
        self._asns: list[str] = []
        self._countries: list[str] = []

    @classmethod
    def load(cls, url: str = IP2ASN_V4_URL, timeout: float = 30.0) -> "AsnDB | None":
        try:
            opener = build_opener(ProxyHandler({}))
            req = Request(url, headers={"User-Agent": "free-world-collector/1.0"})
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(16 * 1024 * 1024)
            text = gzip.decompress(raw).decode("utf-8", "ignore")
            db = cls()
            rows: list[tuple[int, int, str, str]] = []
            for line in text.splitlines():
                parts = line.split("\t")
                if len(parts) < 3:
                    continue
                try:
                    start = int(ipaddress.IPv4Address(parts[0]))
                    end = int(ipaddress.IPv4Address(parts[1]))
                except ValueError:
                    continue
                asn = parts[2].strip()
                if not asn.isdigit():
                    asn = ""
                country = parts[3].strip().upper() if len(parts) > 3 else ""
                if len(country) != 2 or not country.isalpha():
                    country = ""
                if not asn and not country:
                    continue
                rows.append((start, end, ("AS" + asn) if asn and asn != "0" else "", country))
            rows.sort(key=lambda r: r[0])
            db._starts = [r[0] for r in rows]
            db._ends = [r[1] for r in rows]
            db._asns = [r[2] for r in rows]
            db._countries = [r[3] for r in rows]
            return db if rows else None
        except Exception:  # noqa: BLE001 - optional enrichment
            return None

    def _row(self, ip: ipaddress.IPv4Address) -> tuple[str | None, str | None]:
        n = int(ip)
        idx = bisect_right(self._starts, n) - 1
        if idx >= 0 and n <= self._ends[idx]:
            return (self._asns[idx] or None, self._countries[idx] or None)
        return (None, None)

    def lookup_ip(self, ip: str) -> tuple[str | None, str | None]:
        try:
            addr = ipaddress.IPv4Address(ip.strip("[]"))
        except ValueError:
            return (None, None)
        return self._row(addr)

    def lookup(self, host: str) -> tuple[str | None, str | None]:
        try:
            addr = ipaddress.IPv4Address(host.strip("[]"))
        except ValueError:
            return (None, None)
        return self._row(addr)


def resolve_hosts(hosts: list[str], db: AsnDB | None, workers: int = 12) -> dict[str, HostInfo]:
    unique = list(dict.fromkeys(hosts))

    def one(host: str) -> tuple[str, HostInfo]:
        direct_ip = None
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
            if isinstance(ip, ipaddress.IPv4Address):
                direct_ip = str(ip)
        except ValueError:
            pass
        ipv4 = direct_ip
        if ipv4 is None:
            try:
                ipv4 = socket.gethostbyname(host)
            except OSError:
                ipv4 = None
        asn = country = None
        if db is not None and ipv4:
            asn, country = db.lookup_ip(ipv4)
        return host, HostInfo(asn=asn, country=country, ipv4=ipv4)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return dict(pool.map(one, unique))
