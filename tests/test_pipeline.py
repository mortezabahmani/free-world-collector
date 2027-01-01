import base64
import ipaddress
import json
from datetime import datetime, timedelta, timezone

import yaml

from freeworld.blacklist import Blocklist
from freeworld.geo import HostInfo
from freeworld.models import Proxy
from freeworld.parse import finalize
from freeworld.pipeline import run_build, should_skip_meta
from freeworld.render import decode_sub
from freeworld.sources import SourceResult, load_sources

PBK = "a" * 43
UUID = "11111111-2222-4333-8444-555555555555"


def make_vless(server, port=443, security="reality", sni="www.microsoft.com"):
    return finalize(
        protocol="vless", server=server, port=port, credential=UUID, security=security,
        sni=sni, network="tcp", pbk=PBK if security == "reality" else "",
        sid="ab12" if security == "reality" else "", fp="chrome",
    )


def make_ss(server, cipher="2022-blake3-aes-256-gcm"):
    return finalize(protocol="ss", server=server, port=8388, credential="pass", cipher=cipher)


def write_sources(tmp_path):
    path = tmp_path / "sources.yml"
    path.write_text("sources:\n  - id: fixture\n    url: https://example.com/sub\n    format: auto\n    max_items: 50\n", encoding="utf-8")
    return path


def fake_fetch_factory(proxies):
    def fetch(src):
        res = SourceResult(source=src, ok=True, status="ok", bytes=100, detected_format="plain", entries=len(proxies), parsed=list(proxies))
        return res
    return fetch


def test_pipeline_groups_and_security(tmp_path):
    sources = write_sources(tmp_path)
    proxies = [
        make_vless("8.8.8.8"), make_vless("8.8.4.4"), make_ss("4.2.2.2"),
        make_vless("9.9.9.9"), make_ss("4.2.2.3"),
        finalize(protocol="vless", server="1.0.0.1", port=80, credential=UUID, security="none"),
    ]

    info = {
        "8.8.8.8": HostInfo(asn="AS1", country="US", ipv4="8.8.8.8"),
        "8.8.4.4": HostInfo(asn="AS2", country="US", ipv4="8.8.4.4"),
        "4.2.2.2": HostInfo(asn="AS3", country="US", ipv4="4.2.2.2"),
        "4.2.2.3": HostInfo(asn="AS4", country="US", ipv4="4.2.2.3"),
        "9.9.9.9": HostInfo(asn="AS5", country="DE", ipv4="9.9.9.9"),
        "1.0.0.1": HostInfo(asn="AS6", country="FR", ipv4="1.0.0.1"),
    }

    def resolve_fn(hosts, db):
        return {h: info.get(h, HostInfo()) for h in hosts}

    def measure_fn(binary, valid, **kwargs):
        return {p.name: [120, 130, 140] for p in valid}

    out = tmp_path / "dist"
    meta = run_build(
        out, sources, mihomo_bin="mihomo", target=5, min_publish=2, group_limit=2,
        use_blocklist=False, fetch_fn=fake_fetch_factory(proxies),
        filter_fn=lambda b, ps, wd: list(ps), measure_fn=measure_fn,
        client_validate_fn=lambda b, t: True, asn_loader=lambda: object(),
        resolve_fn=resolve_fn,
    )
    assert meta["counts"]["unique"] == 6
    assert meta["counts"]["insecure_dropped"] == 1
    assert meta["counts"]["selected"] == 5
    assert meta["selected"]["protocols"] == {"vless": 3, "ss": 2}
    assert meta["selected"]["countries"] == {"DE": 1, "US": 4}
    assert meta["blacklist"]["checked"] is False

    assert len(decode_sub((out / "sub.txt").read_text())) == 5
    clash = yaml.safe_load((out / "clash.yaml").read_text())
    assert len(clash["proxies"]) == 5 and len(clash["proxy-groups"]) == 2
    assert all("reality-opts" in p or p["type"] == "ss" for p in clash["proxies"])

    # group_limit=2 applies to every category while all keeps all targets.
    def count(rel):
        return len(decode_sub((out / rel).read_text()))

    assert count("groups/country-US.txt") == 2
    assert count("groups/country-DE.txt") == 1
    assert count("groups/protocol-vless.txt") == 2
    assert count("groups/protocol-ss.txt") == 2
    assert count("groups/both-US-vless.txt") == 2
    assert count("groups/both-US-ss.txt") == 2
    assert (out / "groups/both-DE-ss.txt").exists() is False
    assert count("groups/both-DE-vless.txt") == 1
    index = json.loads((out / "groups/index.json").read_text())
    assert index["group_limit"] == 2
    assert len(index["groups"]) == 7  # 2 countries + 2 protocols + 3 non-empty cross groups
    assert yaml.safe_load((out / "groups/country-US.yaml").read_text())["proxies"]
    assert meta["groups"]["countries"]["US"]["count"] == 2
    assert meta["groups"]["protocols"]["vless"]["count"] == 2


def test_pipeline_refuses_to_publish_when_too_few_survive(tmp_path):
    sources = write_sources(tmp_path)
    proxies = [make_vless("8.8.8.8"), make_vless("8.8.4.4")]
    fetch = fake_fetch_factory(proxies)
    out = tmp_path / "dist"
    try:
        run_build(
            out, sources, mihomo_bin="mihomo", target=10, min_publish=5, use_blocklist=False,
            fetch_fn=fetch, filter_fn=lambda b, ps, wd: list(ps),
            measure_fn=lambda b, valid, **k: {p.name: [100, 110, 120] for p in valid},
            client_validate_fn=lambda b, t: True, asn_loader=lambda: None,
        )
    except RuntimeError as exc:
        assert "only 2 nodes survived" in str(exc)
    else:
        raise AssertionError("expected build to refuse publishing fewer than min_publish nodes")
    assert not (out / "sub.txt").exists()


def test_country_pools_minimum_50_and_exempt_us_de_tr(tmp_path):
    sources = write_sources(tmp_path)
    proxies = [
        make_vless("8.8.8.8"), make_vless("8.8.4.4"),   # US (exempt)
        make_vless("9.9.9.9"),                           # DE (exempt)
        make_ss("4.2.2.2"),                              # TR (exempt)
        make_vless("1.1.1.1"),                           # GB (below min -> pending)
        make_vless("4.2.2.3"),                           # IN (below min -> pending)
    ]
    info = {
        "8.8.8.8": HostInfo(asn="AS1", country="US", ipv4="8.8.8.8"),
        "8.8.4.4": HostInfo(asn="AS2", country="US", ipv4="8.8.4.4"),
        "9.9.9.9": HostInfo(asn="AS3", country="DE", ipv4="9.9.9.9"),
        "4.2.2.2": HostInfo(asn="AS4", country="TR", ipv4="4.2.2.2"),
        "1.1.1.1": HostInfo(asn="AS5", country="GB", ipv4="1.1.1.1"),
        "4.2.2.3": HostInfo(asn="AS6", country="IN", ipv4="4.2.2.3"),
    }

    def resolve_fn(hosts, db):
        return {h: info.get(h, HostInfo()) for h in hosts}

    out = tmp_path / "dist"
    meta = run_build(
        out, sources, mihomo_bin="mihomo", target=5, min_publish=2, group_limit=150,
        min_country_publish=3, use_blocklist=False, fetch_fn=fake_fetch_factory(proxies),
        filter_fn=lambda b, ps, wd: list(ps),
        measure_fn=lambda b, valid, **k: {p.name: [120, 130, 140] for p in valid},
        client_validate_fn=lambda b, t: True, asn_loader=lambda: object(), resolve_fn=resolve_fn,
    )
    published = meta["groups"]["countries"]
    pending = meta["groups"]["pending"]
    assert sorted(published) == ["DE", "TR", "US"]  # exempt even below 3 nodes
    assert sorted(pending) == ["GB", "IN"]          # non-exempt below 3
    assert published["US"]["name"] == "USA" and published["US"]["title"] == "InternetLabs: USA"
    assert published["DE"]["count"] == 1 and published["TR"]["count"] == 1
    assert pending["IN"]["name"] == "India" and pending["IN"]["published"] is False
    assert len(decode_sub((out / "groups/country-US.txt").read_text())) == 2
    assert not (out / "groups/country-GB.txt").exists()
    assert not (out / "groups/country-IN.txt").exists()
    clash_country = (out / "groups/country-US.yaml").read_text()
    assert "# profile-title: InternetLabs: USA" in clash_country
    assert (out / "groups/country-TR.yaml").exists()
    all_index = json.loads((out / "groups/all.json").read_text())
    assert all_index["all"]["title"] == "InternetLabs: Free World"
    assert all_index["min_country_publish"] == 3
    assert all_index["exempt_countries"] == ["DE", "TR", "US"]
    assert {row["code"] for row in all_index["countries"]} == {"US", "DE", "TR"}
    assert {row["code"] for row in all_index["pending"]} == {"GB", "IN"}
    assert all_index["protocols"]["vless"]["title"] == "InternetLabs: VLESS"
    assert all_index["protocols"]["ss"]["title"] == "InternetLabs: Shadowsocks"
    assert "profile-title: InternetLabs: Free World" in (out / "clash.yaml").read_text()
    assert meta["counts"]["published_countries"] == 3
    assert meta["counts"]["pending_countries"] == 2


def test_freshness_gate():
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    fresh = {"generated_at": (now - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")}
    skip, reason = should_skip_meta(json.dumps(fresh).encode(), now=now, minutes=9)
    assert skip is True and "fresh" in reason
    stale = {"generated_at": (now - timedelta(minutes=12)).isoformat().replace("+00:00", "Z")}
    skip, reason = should_skip_meta(json.dumps(stale).encode(), now=now, minutes=9)
    assert skip is False and "stale" in reason
    skip, reason = should_skip_meta(None, now=now, minutes=9)
    assert skip is False and "no previous" in reason
    skip, reason = should_skip_meta(b"not json", now=now, minutes=9)
    assert skip is False and "unreadable" in reason


def test_blocklist_cidr_membership():
    bl = Blocklist(
        ok=True, entries=1,
        _v4_starts=(int(ipaddress.IPv4Address("198.51.100.0")),),
        _v4_ends=(int(ipaddress.IPv4Address("198.51.100.255")),),
    )
    assert bl.contains("198.51.100.5") is True
    assert bl.contains("198.51.101.5") is False
    assert bl.contains(None) is False
    assert bl.contains("not-an-ip") is False
    assert Blocklist(ok=False).contains("198.51.100.5") is False
