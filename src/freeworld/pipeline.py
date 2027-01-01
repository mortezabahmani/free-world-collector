"""Build orchestration: fetch -> normalize/dedupe -> secure/blacklist filter -> test -> select -> group outputs."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Any, Callable

from .blacklist import Blocklist
from .geo import AsnDB, HostInfo, resolve_hosts
from .mihomo import filter_valid, measure_delays, mihomo_version, validate_client_config
from .models import Proxy
from .render import TEST_URL, TEST_URLS, decode_sub, render_clash, render_sub
from .score import Scored, preferred_security, score_result, select_country_pool, select_proxies, static_score
from .sources import Source, SourceResult, fetch_and_parse, load_sources
from .titles import ALL_TITLE, COUNTRY_NAMES, PROTOCOLS, both_title, country_name, country_title, protocol_title

GATE_MINUTES = 8
PROTOCOL_ORDER = ("vless", "trojan", "vmess", "ss")
CC_RE = re.compile(r"^[A-Z]{2}$")
# Country subs normally need at least 50 survivors; these three are always
# published if they have any survivors (and can grow up to the 150 group cap).
EXEMPT_MIN_COUNTRIES = frozenset({"US", "DE", "TR"})
MIN_COUNTRY_PUBLISH = 50
COUNTRY_POOL_TARGET = 150


def should_skip_meta(raw: bytes | str | None, *, now: datetime | None = None, minutes: int = GATE_MINUTES) -> tuple[bool, str]:
    if not raw:
        return False, "no previous meta.json; building"
    try:
        meta = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        generated = datetime.fromisoformat(str(meta["generated_at"]).replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001
        return False, "previous meta.json unreadable; building"
    now = now or datetime.now(timezone.utc)
    age = now - generated
    if age < timedelta(minutes=minutes):
        return True, f"fresh ({age.total_seconds():.0f}s old < {minutes}m); skipping"
    return False, f"stale ({age.total_seconds():.0f}s old); building"


def gate_from_env(meta_file: str | None = None, *, minutes: int = GATE_MINUTES) -> tuple[bool, str]:
    force = os.environ.get("FORCE", "").lower() in ("1", "true", "yes", "on")
    if force:
        return False, "force input set; skipping freshness gate"
    path = Path(meta_file or os.environ.get("META_FILE", "").strip())
    if not path.is_file():
        return False, "no dist/meta.json in the data repo yet; building"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return False, f"cannot read previous meta.json ({exc}); building"
    return should_skip_meta(raw, minutes=minutes)


TEST_PROTOCOL_QUOTAS = {"vless": 420, "vmess": 160, "trojan": 80, "ss": 30}
# Thin/target countries first so they get test slots before large pools fill the cap.
TEST_COUNTRY_QUOTAS = (
    ("IN", 60), ("JP", 80), ("NL", 110), ("TR", 70), ("DE", 140), ("GB", 160),
    ("US", 160), ("FR", 100), ("CA", 60), ("RO", 60), ("RU", 60), ("CN", 60), ("HK", 60),
)


def _select_for_testing(
    unique: list[Proxy], *, max_test: int, host_cap: int, hostinfo: dict[str, HostInfo],
    asn_cap: int, quotas: dict[str, int] | None = None,
    country_map: dict[str, str] | None = None,
    country_quotas: tuple[tuple[str, int], ...] | None = None,
) -> list[Proxy]:
    """Reserve test slots per protocol, then fill the rest by static score.

    Without this, vless/REALITY:443 nodes take every test slot and the grouped
    protocol files never get a fair chance to show VMess, Trojan or SS nodes.
    """
    quotas = quotas or TEST_PROTOCOL_QUOTAS
    ranked_all = sorted(unique, key=lambda p: (-static_score(p), p.name))
    by_proto = {
        proto: sorted([p for p in unique if p.protocol == proto], key=lambda p: (-static_score(p), p.name))
        for proto in PROTOCOL_ORDER
    }
    chosen: list[Proxy] = []
    chosen_keys: set[str] = set()
    by_host: dict[str, int] = {}
    by_asn: dict[str, int] = {}

    def try_add(p: Proxy) -> bool:
        key = p.canonical_key()
        if key in chosen_keys:
            return False
        host = p.host_key
        if by_host.get(host, 0) >= host_cap:
            return False
        info = hostinfo.get(host)
        asn = info.asn if info else None
        if asn and by_asn.get(asn, 0) >= asn_cap:
            return False
        if len(chosen) >= max_test:
            return False
        chosen.append(p)
        chosen_keys.add(key)
        by_host[host] = by_host.get(host, 0) + 1
        if asn:
            by_asn[asn] = by_asn.get(asn, 0) + 1
        return True

    for proto in PROTOCOL_ORDER:
        quota = quotas.get(proto, 0)
        added = 0
        for p in by_proto.get(proto, []):
            if added >= quota or len(chosen) >= max_test:
                break
            if try_add(p):
                added += 1
    if country_map:
        for cc, quota in (country_quotas or TEST_COUNTRY_QUOTAS):
            if len(chosen) >= max_test:
                break
            added = 0
            pool = [p for p in ranked_all if country_map.get(p.host_key, "XX") == cc]
            for p in pool:
                if added >= quota or len(chosen) >= max_test:
                    break
                if p.canonical_key() in chosen_keys:
                    continue
                if try_add(p):
                    added += 1
    for p in ranked_all:
        if len(chosen) >= max_test:
            break
        try_add(p)
    return chosen


def _write_group_file(out_path: Path, rel_base: str, proxies: list[Proxy], generated_at: str, title: str) -> None:
    sub_text = render_sub(proxies)
    assert len(decode_sub(sub_text)) == len(proxies), "group sub line count mismatch"
    header = (
        f"# profile-title: {title}\n"
        f"# profile-update-interval: 10\n"
        f"# generated_at: {generated_at}\n"
        f"# nodes: {len(proxies)}\n"
    )
    (out_path / f"{rel_base}.txt").write_text(sub_text + "\n", encoding="utf-8")
    (out_path / f"{rel_base}.yaml").write_text(render_clash(proxies, header), encoding="utf-8")


def _write_groups(
    out_path: Path,
    selected: list[Scored],
    country_pools: dict[str, dict[str, Any]],
    generated_at: str,
    *,
    group_limit: int = 150,
    min_country_publish: int = MIN_COUNTRY_PUBLISH,
    exempt_countries: frozenset[str] = EXEMPT_MIN_COUNTRIES,
) -> dict[str, Any]:
    groups_dir = out_path / "groups"
    groups_dir.mkdir(parents=True, exist_ok=True)
    index_entries: list[dict[str, Any]] = []
    countries: dict[str, dict[str, Any]] = {}
    pending: dict[str, dict[str, Any]] = {}
    protocols: dict[str, dict[str, Any]] = {}
    both: dict[str, dict[str, Any]] = {}

    def emit(kind: str, cc: str | None, proto: str | None, items: list[Scored], title: str) -> None:
        items = items[:group_limit]
        if not items:
            return
        payload = [x.proxy for x in items]
        count = len(payload)
        if kind == "country":
            file_base = f"country-{cc}"
            entry = {"kind": kind, "title": title, "country": cc, "count": count}
        elif kind == "protocol":
            file_base = f"protocol-{proto}"
            entry = {"kind": kind, "title": title, "protocol": proto, "count": count}
        else:
            file_base = f"both-{cc}-{proto}"
            entry = {"kind": kind, "title": title, "country": cc, "protocol": proto, "count": count}
        entry["sub"] = "groups/" + file_base + ".txt"
        entry["clash"] = "groups/" + file_base + ".yaml"
        _write_group_file(out_path, f"groups/{file_base}", payload, generated_at, title)
        index_entries.append(entry)

    # Protocol groups come from the global all list.
    for proto in PROTOCOL_ORDER:
        items = [x for x in selected if x.proxy.protocol == proto]
        if not items:
            continue
        title = protocol_title(proto)
        protocols[proto] = {
            "title": title,
            "count": len(items[:group_limit]),
            "countries": dict(sorted(Counter((x.country or "XX") for x in items[:group_limit]).items())),
        }
        emit("protocol", None, proto, items, title)

    # Country groups come from the larger per-country pools.
    for cc in sorted(country_pools):
        info = country_pools[cc]
        if not CC_RE.fullmatch(cc) or cc == "XX":
            continue
        pool: list[Scored] = info["items"]
        published = bool(info["published"] and pool)
        proto_counts = dict(sorted(Counter(x.proxy.protocol for x in pool).items()))
        row = {
            "code": cc,
            "name": country_name(cc),
            "title": country_title(cc),
            "count": min(len(pool), group_limit) if published else len(pool),
            "eligible": int(info["eligible"]),
            "min_required": min_country_publish,
            "exempt": cc in exempt_countries,
            "published": published,
            "protocols": proto_counts,
        }
        if not published:
            pending[cc] = row
            continue
        countries[cc] = row
        title = country_title(cc)
        emit("country", cc, None, pool, title)
        both.setdefault(cc, {})
        for proto in PROTOCOL_ORDER:
            items = [x for x in pool if x.proxy.protocol == proto]
            if not items:
                continue
            both[cc][proto] = len(items[:group_limit])
            emit("both", cc, proto, items, both_title(cc, proto))

    index = {"generated_at": generated_at, "group_limit": group_limit, "groups": index_entries}
    (groups_dir / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "countries": countries,
        "pending": pending,
        "protocols": protocols,
        "both": both,
        "entries": len(index_entries),
        "index_entries": index_entries,
    }


def run_build(
    out_dir: str | Path,
    sources_path: str | Path,
    *,
    mihomo_bin: str,
    rounds: int = 3,
    max_test: int = 1200,
    target: int = 150,
    min_publish: int = 30,
    timeout_ms: int = 4000,
    workers: int = 64,
    test_host_cap: int = 10,
    test_asn_cap: int = 60,
    max_per_host: int = 6,
    max_per_asn: int = 15,
    max_per_country: int = 40,
    group_limit: int = 150,
    min_country_publish: int = MIN_COUNTRY_PUBLISH,
    country_pool_target: int = COUNTRY_POOL_TARGET,
    exempt_min_countries: frozenset[str] = EXEMPT_MIN_COUNTRIES,
    use_asn: bool = True,
    use_blocklist: bool = True,
    fetch_fn: Callable[[Source], SourceResult] = fetch_and_parse,
    filter_fn: Callable[[str, list[Proxy], str], list[Proxy]] = filter_valid,
    measure_fn: Callable[..., dict[str, list[int]]] = measure_delays,
    client_validate_fn: Callable[[str, str], bool] | None = None,
    asn_loader: Callable[[], AsnDB | None] | None = None,
    blocklist_loader: Callable[[], Blocklist] | None = None,
    resolve_fn: Callable[[list[str], AsnDB | None], dict[str, HostInfo]] = resolve_hosts,
) -> dict[str, Any]:
    started = time.monotonic()
    now = datetime.now(timezone.utc)
    generated_at = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    out_path = Path(out_dir)
    sources = load_sources(sources_path)
    enabled = [s for s in sources if s.enabled]
    print(f"[sources] {len(enabled)} enabled of {len(sources)}", flush=True)

    fetched_by_id: dict[str, SourceResult] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(5, len(enabled)))) as pool:
        for res in pool.map(fetch_fn, enabled):
            fetched_by_id[res.source.id] = res
    results: list[SourceResult] = []
    for src in sources:
        if not src.enabled:
            res = SourceResult(source=src, ok=True, status="disabled")
        else:
            res = fetched_by_id.get(src.id) or SourceResult(source=src, status="not-fetched", error="source was not fetched")
        results.append(res)
        if src.enabled:
            state = "ok" if res.ok else "FAIL"
            print(f"[fetch] {src.id}: {state} format={res.detected_format} entries={res.entries} parsed={len(res.parsed)} invalid={res.invalid} bytes={res.bytes} {res.status} {res.error[:80]}", flush=True)

    all_parsed: list[Proxy] = []
    for res in results:
        all_parsed.extend(res.parsed)
    unique_map: dict[str, Proxy] = {}
    for p in all_parsed:
        key = p.canonical_key()
        if key not in unique_map:
            unique_map[key] = p.named()
    unique = list(unique_map.values())
    fetched_count = len(all_parsed)
    print(f"[normalize] fetched={fetched_count} unique={len(unique)} duplicates={fetched_count - len(unique)}", flush=True)
    if not unique:
        raise RuntimeError("no supported proxies fetched from any source")

    secure_unique = [p for p in unique if preferred_security(p)]
    insecure_dropped = len(unique) - len(secure_unique)
    print(f"[security] secure={len(secure_unique)} dropped_insecure={insecure_dropped} (require TLS/REALITY; SS only 2022-blake3)", flush=True)
    if not secure_unique:
        raise RuntimeError("no TLS/REALITY or SS-2022 proxies left after security filter")

    asn_map: dict[str, str | None] = {}
    country_map: dict[str, str] = {}
    hostinfo: dict[str, HostInfo] = {}
    if use_asn:
        loader = asn_loader or (lambda: AsnDB.load())
        db = loader()
        if db is not None:
            hosts = [p.host_key for p in secure_unique]
            hostinfo = resolve_fn(hosts, db)
            asn_map = {h: (i.asn if i else None) for h, i in hostinfo.items()}
            country_map = {h: ((i.country if i else None) or "XX") for h, i in hostinfo.items()}
            known = sum(1 for i in hostinfo.values() if i.country)
            print(f"[geo] countries resolved for {known} of {len(hostinfo)} hosts", flush=True)
        else:
            print("[geo] database unavailable; ASN/country caps disabled and country=XX", flush=True)

    blocklist = (blocklist_loader or (lambda: Blocklist.load()))() if use_blocklist else Blocklist(ok=False, error="disabled")
    blocked_count = 0
    allowed: list[Proxy] = []
    if blocklist.ok:
        for p in secure_unique:
            info = hostinfo.get(p.host_key) if hostinfo else None
            ip = info.ipv4 if info else None
            if not ip:
                try:
                    import ipaddress
                    parsed = ipaddress.ip_address(p.server)
                    ip = str(parsed) if parsed.version == 4 else None
                except ValueError:
                    ip = None
            if blocklist.contains(ip):
                blocked_count += 1
                continue
            allowed.append(p)
        print(f"[blacklist] DROP entries={blocklist.entries} blocked={blocked_count}", flush=True)
    else:
        allowed = secure_unique
        print(f"[blacklist] skipped: {blocklist.error or 'unavailable'}", flush=True)

    candidates = _select_for_testing(
        allowed, max_test=max_test, host_cap=test_host_cap, hostinfo=hostinfo,
        asn_cap=test_asn_cap, country_map=country_map, country_quotas=TEST_COUNTRY_QUOTAS,
    )
    print(f"[preselect] testing={len(candidates)} (cap={max_test})", flush=True)

    with tempfile.TemporaryDirectory(prefix="freeworld-validate-") as workdir:
        valid = filter_fn(mihomo_bin, candidates, workdir)
    invalid_count = len(candidates) - len(valid)
    print(f"[mihomo] parse-valid={len(valid)} rejected={invalid_count} version={mihomo_version(mihomo_bin)}", flush=True)
    if not valid:
        raise RuntimeError("Mihomo rejected every candidate config; refusing to publish")

    latencies = measure_fn(mihomo_bin, valid, rounds=rounds, timeout_ms=timeout_ms, workers=workers, urls=TEST_URLS)
    scored: list[Scored] = []
    for p in valid:
        host = p.host_key
        scored.append(score_result(p, latencies.get(p.name, []), rounds, asn=asn_map.get(host), country=country_map.get(host, "XX")))
    survive_any = sum(1 for s in scored if s.survival >= 1)
    survive_two = sum(1 for s in scored if s.survival >= 2)
    survive_all = sum(1 for s in scored if s.survival >= rounds)
    print(f"[test] rounds={rounds} survive>=1={survive_any} survive>=2={survive_two} survive_all={survive_all} of {len(valid)}", flush=True)

    selected, selection = select_proxies(
        scored, target=target, min_survival=2, max_per_host=max_per_host,
        max_per_asn=max_per_asn, max_per_country=max_per_country,
        reserve_non_vless=20, min_publish=min_publish,
    )
    print(f"[select] selected={len(selected)} eligible={selection['eligible']} degraded={selection['degraded']} publishable={selection['publishable']} skipped={selection['skipped']} countries={selection['countries']}", flush=True)
    if not selection["publishable"]:
        raise RuntimeError(f"only {len(selected)} nodes survived >=2/{rounds} rounds; need at least {min_publish}; keeping previous dist")

    selected_proxies = [s.proxy for s in selected]

    # Country pools are independent of the global 150-node "all" selection.
    # US/DE/TR are exempt from the 50-node publishing threshold and can grow up
    # to the 150-node group cap like every other published country.
    eligible_all = [x for x in scored if x.survival >= 2]
    country_pools: dict[str, dict[str, Any]] = {}
    for cc in sorted({(x.country or "XX") for x in eligible_all}):
        if cc == "XX" or not CC_RE.fullmatch(cc):
            continue
        pool, csum = select_country_pool(
            scored, country=cc, target=country_pool_target, min_survival=2,
            max_per_host=max_per_host, max_per_asn=max_per_asn,
        )
        if not pool:
            continue
        published = cc in exempt_min_countries or len(pool) >= min_country_publish
        country_pools[cc] = {
            "items": pool,
            "eligible": csum["eligible"],
            "published": published,
            "protocols": csum["protocols"],
        }
    published_cc = sorted(cc for cc, info in country_pools.items() if info["published"])
    pending_cc = sorted(cc for cc, info in country_pools.items() if not info["published"])
    pool_counts = {cc: len(country_pools[cc]["items"]) for cc in published_cc}
    print(f"[countries] published={pool_counts} pending={ {cc: len(country_pools[cc]['items']) for cc in pending_cc} } min={min_country_publish} exempt={sorted(exempt_min_countries)}", flush=True)

    sub_text = render_sub(selected_proxies)
    assert len(decode_sub(sub_text)) == len(selected_proxies), "sub.txt line count mismatch"
    header = (
        f"# profile-title: {ALL_TITLE}\n"
        "# profile-update-interval: 10\n"
        f"# generated_at: {generated_at}\n"
        f"# nodes: {len(selected_proxies)}\n"
    )
    clash_text = render_clash(selected_proxies, header)
    validate = client_validate_fn or (lambda binary, text: validate_client_config(binary, text))
    if not validate(mihomo_bin, clash_text):
        raise RuntimeError("final clash.yaml failed mihomo -t; refusing to publish")

    out_path.mkdir(parents=True, exist_ok=True)
    (out_path / "sub.txt").write_text(sub_text + "\n", encoding="utf-8")
    (out_path / "clash.yaml").write_text(clash_text, encoding="utf-8")
    groups = _write_groups(
        out_path, selected, country_pools, generated_at,
        group_limit=group_limit, min_country_publish=min_country_publish,
        exempt_countries=exempt_min_countries,
    )
    all_index = {
        "schema_version": 3,
        "generated_at": generated_at,
        "all": {"title": ALL_TITLE, "sub": "sub.txt", "clash": "clash.yaml", "count": len(selected_proxies)},
        "group_limit": group_limit,
        "min_country_publish": min_country_publish,
        "exempt_countries": sorted(exempt_min_countries),
        "countries": sorted(groups["countries"].values(), key=lambda r: (-r["count"], r["code"])),
        "pending": sorted(groups["pending"].values(), key=lambda r: (-r["eligible"], r["code"])),
        "protocols": groups["protocols"],
        "both": groups["both"],
        "groups": groups["index_entries"],
    }
    (out_path / "groups" / "all.json").write_text(json.dumps(all_index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    direct_ip = sum(1 for p in selected_proxies if _is_ipv4_literal(p.server))
    meta: dict[str, Any] = {
        "schema_version": 2,
        "generated_at": generated_at,
        "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "commit": os.environ.get("GITHUB_SHA", "local"),
        "counts": {
            "sources_total": len(sources),
            "sources_ok": sum(1 for r in results if r.ok and r.source.enabled),
            "sources_failed": sum(1 for r in results if not r.ok and r.source.enabled),
            "entries_fetched": fetched_count,
            "unique": len(unique),
            "insecure_dropped": insecure_dropped,
            "blacklisted_dropped": blocked_count,
            "candidates_tested": len(candidates),
            "mihomo_valid": len(valid),
            "mihomo_invalid": invalid_count,
            "survived_any": survive_any,
            "survived_two_rounds": survive_two,
            "survived_all": survive_all,
            "selected": len(selected_proxies),
            "selected_direct_ipv4_endpoints": direct_ip,
            "selected_domain_endpoints": len(selected_proxies) - direct_ip,
            "groups": groups["entries"],
            "published_countries": len(published_cc),
            "pending_countries": len(pending_cc),
            "country_pool_nodes": sum(pool_counts.values()),
        },
        "test": {
            "enabled": True,
            "rounds": rounds,
            "urls": list(TEST_URLS[:rounds]) if rounds <= len(TEST_URLS) else list(TEST_URLS),
            "timeout_ms": timeout_ms,
            "mihomo_version": mihomo_version(mihomo_bin),
            "survival_required": 2,
        },
        "security": {
            "require_tls_or_reality": True,
            "shadowsocks_only_2022_blake3": True,
            "prefer_direct_ipv4_endpoints": True,
            "clash_dns": "fake-ip + DoH (1.1.1.1/8.8.8.8) + respect-rules",
        },
        "geo": {"known_countries": sum(1 for c in selection["countries"] if c != "XX")},
        "blacklist": {"checked": blocklist.ok, "entries": blocklist.entries, "blocked": blocked_count, "error": blocklist.error[:160]},
        "selection": selection,
        "groups": {
            "limit": group_limit,
            "min_country_publish": min_country_publish,
            "exempt_countries": sorted(exempt_min_countries),
            "countries": groups["countries"],
            "pending": groups["pending"],
            "protocols": groups["protocols"],
            "both": groups["both"],
            "index": "groups/index.json",
            "all": "groups/all.json",
        },
        "selected": {
            "protocols": dict(Counter(p.protocol for p in selected_proxies)),
            "security": dict(Counter("ss-2022-blake3" if p.protocol == "ss" else p.security for p in selected_proxies)),
            "networks": dict(Counter(p.network for p in selected_proxies)),
            "ports": dict(Counter(str(p.port) for p in selected_proxies)),
            "countries": dict(sorted(Counter((s.country or "XX") for s in selected).items())),
        },
        "sources": [
            {
                "id": r.source.id, "ok": r.ok, "status": r.status, "enabled": r.source.enabled,
                "bytes": r.bytes, "format": r.detected_format, "entries": r.entries,
                "parsed": len(r.parsed), "invalid": r.invalid, "error": r.error[:160],
            }
            for r in results
        ],
        "duration_seconds": round(time.monotonic() - started, 2),
    }
    (out_path / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[render] all={len(selected_proxies)} groups={groups['entries']} countries={len(groups['countries'])} pending={len(groups['pending'])} protocols={len(groups['protocols'])} direct_ip={direct_ip} domain={len(selected_proxies)-direct_ip}", flush=True)
    return meta


def _is_ipv4_literal(host: str) -> bool:
    import ipaddress
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
    except ValueError:
        return False
