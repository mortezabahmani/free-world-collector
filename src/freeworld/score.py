"""Static heuristics and final selection for an Iran-facing public node list."""

from __future__ import annotations

from dataclasses import dataclass
from collections import Counter
import math
from typing import Iterable

from .models import Proxy

CDN_SUFFIXES = (
    "cloudflare.com", "workers.dev", "pages.dev", "vercel.app", "netlify.app",
    "fastly.net", "github.io", "jsdelivr.net", "herokuapp.com", "fly.dev", "deno.dev",
    "r2.dev", "azureedge.net", "akamaized.net", "b-cdn.net", "gcorelabs.net",
)
FAMOUS_SNI = (
    "cloudflare.com", "microsoft.com", "apple.com", "icloud.com", "google.com",
    "amazon.com", "yahoo.com", "github.com", "fastly.com", "mozilla.org",
    "office.com", "live.com", "bing.com", "whatsapp.com", "instagram.com",
    "telegram.org", "discord.com", "twitter.com", "x.com", "speedtest.net",
)
GOOD_PORTS = {8443, 2053, 2083, 2087, 2096, 9443}


def _ends_with_any(host: str, suffixes: Iterable[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes)


def _is_ip_literal(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def preferred_security(p: Proxy) -> bool:
    """Drop plaintext/legacy transport choices; SS 2022 ciphers are kept."""
    if p.protocol in ("vless", "vmess", "trojan"):
        return p.security in ("tls", "reality")
    return p.cipher.startswith("2022-blake3-")


def static_score(p: Proxy) -> float:
    score = 0.0
    if _is_ip_literal(p.server):
        # Direct-IP endpoints avoid resolving a proxy hostname on the client
        # (no endpoint DNS lookup to leak) and are strongly preferred.
        score += 3.0
    if p.protocol == "vless":
        score += 4
    elif p.protocol == "trojan":
        score += 3
    elif p.protocol == "ss":
        score -= 0.5
    else:  # vmess
        score -= 1

    if p.security == "reality":
        score += 5
        if p.network == "tcp":
            score += 1
    elif p.security == "tls":
        score += 3
    else:
        score -= 4

    if p.network in ("ws", "grpc", "xhttp"):
        score += 2

    if p.port == 443:
        score += 4
    elif p.port in GOOD_PORTS:
        score += 1.5
    elif p.port == 80:
        score += 0.5
    else:
        score -= 1

    server = p.server.lower()
    sni = p.sni.lower()
    host_header = p.host.lower()
    if _ends_with_any(server, CDN_SUFFIXES) or _ends_with_any(host_header, CDN_SUFFIXES) or _ends_with_any(sni, CDN_SUFFIXES):
        score += 2
    if sni and _ends_with_any(sni, FAMOUS_SNI):
        score += 1.5
    if p.protocol == "vless" and p.security == "reality" and p.port == 443 and sni:
        score += 1.5
    if p.network == "tcp" and p.security == "none":
        score -= 2
    if p.protocol == "vmess" and p.security == "none":
        score -= 1
    return score


@dataclass(frozen=True)
class Scored:
    proxy: Proxy
    latencies_ms: tuple[int, ...]
    rounds: int
    asn: str | None = None
    country: str | None = None
    static: float = 0.0
    total: float = 0.0
    survival: int = 0
    latency_ms: int | None = None

    @property
    def host(self) -> str:
        return self.proxy.host_key


def _latency_bonus(ms: int | None) -> float:
    if ms is None:
        return 0.0
    # Speed is only a small tie-breaker: 0.5–2 bonus points below ~1.5s.
    return max(0.0, min(2.0, 2.0 - math.log10(max(ms, 50)) * 0.5))


def score_result(proxy: Proxy, latencies_ms: list[int], rounds: int, asn: str | None = None, country: str | None = None) -> Scored:
    lat = tuple(sorted(int(x) for x in latencies_ms if x and x > 0))
    survival = len(lat)
    s = static_score(proxy)
    survival_bonus = {0: -10.0, 1: 0.0, 2: 7.0, 3: 12.0}.get(survival, 12.0 + (survival - 3) * 1.0)
    median = lat[len(lat) // 2] if lat else None
    total = s + survival_bonus + _latency_bonus(median)
    return Scored(
        proxy=proxy,
        latencies_ms=lat,
        rounds=rounds,
        asn=asn,
        country=country or "XX",
        static=s,
        total=round(total, 3),
        survival=survival,
        latency_ms=median,
    )


def select_proxies(
    results: Iterable[Scored],
    *,
    target: int = 100,
    min_survival: int = 2,
    max_per_host: int = 5,
    max_per_asn: int = 12,
    max_per_country: int = 40,
    reserve_non_vless: int = 0,
    min_publish: int = 30,
) -> tuple[list[Scored], dict]:
    candidates = [r for r in results if r.survival >= min_survival]
    candidates.sort(key=lambda r: (-r.total, -r.static, r.latency_ms if r.latency_ms is not None else 10**9, r.proxy.name))
    host_counts: dict[str, int] = {}
    asn_counts: dict[str, int] = {}
    country_counts: dict[str, int] = {}
    selected: list[Scored] = []
    selected_keys: set[str] = set()
    skipped = {"host_cap": 0, "asn_cap": 0, "country_cap": 0, "over_target": 0}

    def add_until(pool: list[Scored], limit: int) -> None:
        for item in pool:
            if len(selected) >= limit:
                break
            key = item.proxy.canonical_key()
            if key in selected_keys:
                continue
            host = item.host
            if host_counts.get(host, 0) >= max_per_host:
                skipped["host_cap"] += 1
                continue
            asn = item.asn
            if asn and asn_counts.get(asn, 0) >= max_per_asn:
                skipped["asn_cap"] += 1
                continue
            country = item.country or "XX"
            if country != "XX" and country_counts.get(country, 0) >= max_per_country:
                skipped["country_cap"] += 1
                continue
            selected.append(item)
            selected_keys.add(key)
            host_counts[host] = host_counts.get(host, 0) + 1
            if asn:
                asn_counts[asn] = asn_counts.get(asn, 0) + 1
            if country != "XX":
                country_counts[country] = country_counts.get(country, 0) + 1

    # Give other protocols a chance to appear in the all list before vless fills
    # the remaining slots. If fewer survive, pass two simply fills with vless.
    if reserve_non_vless > 0:
        add_until([r for r in candidates if r.proxy.protocol != "vless"], min(target, reserve_non_vless))
    add_until(candidates, target)
    selected.sort(key=lambda r: (-r.total, -r.static, r.latency_ms if r.latency_ms is not None else 10**9, r.proxy.name))
    capped = skipped["host_cap"] + skipped["asn_cap"] + skipped["country_cap"]
    skipped["over_target"] = max(0, len(candidates) - len(selected) - capped)
    summary = {
        "eligible": len(candidates),
        "selected": len(selected),
        "degraded": len(selected) < 80,
        "publishable": len(selected) >= min_publish,
        "min_publish": min_publish,
        "reserve_non_vless": reserve_non_vless,
        "skipped": skipped,
        "unique_hosts": len(host_counts),
        "unique_asns": len(asn_counts),
        "unique_countries": len(country_counts),
        "countries": dict(sorted(Counter(item.country or "XX" for item in selected).items())),
        "protocols": dict(sorted(Counter(item.proxy.protocol for item in selected).items())),
    }
    return selected, summary


def select_country_pool(
    results: Iterable[Scored],
    *,
    country: str,
    target: int = 150,
    min_survival: int = 2,
    max_per_host: int = 6,
    max_per_asn: int = 15,
) -> tuple[list[Scored], dict]:
    """Pick a country's best survivors without the global 150/country-40 limits."""
    candidates = [r for r in results if (r.country or "XX") == country and r.survival >= min_survival]
    candidates.sort(key=lambda r: (-r.total, -r.static, r.latency_ms if r.latency_ms is not None else 10**9, r.proxy.name))
    host_counts: dict[str, int] = {}
    asn_counts: dict[str, int] = {}
    selected: list[Scored] = []
    skipped = {"host_cap": 0, "asn_cap": 0, "over_target": 0}
    for item in candidates:
        if len(selected) >= target:
            skipped["over_target"] += 1
            continue
        host = item.host
        if host_counts.get(host, 0) >= max_per_host:
            skipped["host_cap"] += 1
            continue
        asn = item.asn
        if asn and asn_counts.get(asn, 0) >= max_per_asn:
            skipped["asn_cap"] += 1
            continue
        selected.append(item)
        host_counts[host] = host_counts.get(host, 0) + 1
        if asn:
            asn_counts[asn] = asn_counts.get(asn, 0) + 1
    summary = {
        "country": country,
        "eligible": len(candidates),
        "selected": len(selected),
        "skipped": skipped,
        "protocols": dict(sorted(Counter(item.proxy.protocol for item in selected).items())),
    }
    return selected, summary

