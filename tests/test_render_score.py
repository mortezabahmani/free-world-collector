from collections import Counter

import yaml

from freeworld.models import Proxy
from freeworld.parse import finalize
from freeworld.render import client_config, decode_sub, render_clash, render_sub, to_mihomo
from freeworld.score import preferred_security, score_result, select_proxies, static_score

PBK = "a" * 43
UUID = "11111111-2222-4333-8444-555555555555"


def vless(server="8.8.8.8", port=443, security="reality", network="tcp", sni="www.microsoft.com"):
    return finalize(
        protocol="vless", server=server, port=port, credential=UUID, security=security,
        sni=sni, network=network, pbk=PBK if security == "reality" else "",
        sid="ab12" if security == "reality" else "", fp="chrome",
        path="/x" if network in ("ws", "xhttp") else "", host="edge.example.com" if network in ("ws", "xhttp") else "",
        service_name="svc" if network == "grpc" else "", mode="auto" if network == "xhttp" else "",
    )


def test_security_filter():
    assert preferred_security(vless()) is True
    assert preferred_security(vless(security="tls")) is True
    assert preferred_security(vless(security="none")) is False
    ss_old = finalize(protocol="ss", server="1.1.1.1", port=8388, credential="pass", cipher="aes-256-gcm")
    ss_new = finalize(protocol="ss", server="1.1.1.1", port=8388, credential="pass", cipher="2022-blake3-aes-256-gcm")
    assert preferred_security(ss_old) is False
    assert preferred_security(ss_new) is True


def test_static_score_prefers_direct_ip_and_443_reality():
    direct = vless(server="8.8.8.8", security="reality", network="tcp")
    domain = vless(server="example.com", security="reality", network="tcp")
    plain = vless(server="8.8.8.8", security="none", network="tcp")
    assert static_score(direct) > static_score(domain) > static_score(plain)


def test_mihomo_and_client_config():
    p = vless(server="8.8.8.8", security="reality", network="tcp")
    d = to_mihomo(p)
    assert d["type"] == "vless" and d["tls"] is True and d["servername"] == "www.microsoft.com"
    assert d["reality-opts"]["public-key"] == PBK and d["flow"] == "xtls-rprx-vision"
    assert d["skip-cert-verify"] is False
    x = to_mihomo(vless(network="xhttp", security="tls", sni="t.example.com"))
    assert x["xhttp-opts"] == {"path": "/x", "host": "edge.example.com", "mode": "auto"}
    cfg = client_config([p])
    assert cfg["dns"]["respect-rules"] is True and cfg["dns"]["enhanced-mode"] == "fake-ip"
    assert all("https://" in s for s in cfg["dns"]["nameserver"])
    assert [g["name"] for g in cfg["proxy-groups"]] == ["PROXY", "Auto"]
    assert cfg["rules"][-1] == "MATCH,PROXY"
    parsed = yaml.safe_load(render_clash([p]))
    assert parsed["proxies"][0]["name"] == p.name
    lines = decode_sub(render_sub([p]))
    assert lines == [__import__("freeworld.parse", fromlist=["to_uri"]).to_uri(p)]


def test_selection_caps_and_survival():
    rows = []
    for i in range(8):
        p = vless(server=f"8.8.8.{i + 1}")
        rows.append(score_result(p, [100 + i, 110, 120], 3, asn=f"AS{i // 2}", country="US" if i < 6 else "DE"))
    # One host gets many nodes: cap to 1.
    same_host = vless(server="9.9.9.9", port=8443)
    rows.append(score_result(same_host, [200, 210], 3, asn="AS99", country="FR"))
    same_host2 = vless(server="9.9.9.9", port=2053)
    rows.append(score_result(same_host2, [200, 210], 3, asn="AS99", country="FR"))
    dead = score_result(vless(server="1.0.0.1"), [], 3, asn="AS1", country="FR")
    selected, summary = select_proxies(rows + [dead], target=10, max_per_host=1, max_per_asn=2, max_per_country=3, min_publish=2)
    assert dead not in selected
    assert len(selected) == 6  # US cap 3 + DE 2 + one of the duplicate FR host nodes
    assert Counter(x.country for x in selected) == {"US": 3, "DE": 2, "FR": 1}
    assert summary["skipped"]["country_cap"] > 0
    assert summary["skipped"]["host_cap"] > 0
    assert summary["publishable"] is True


def test_selection_min_publish_blocks_tiny_list():
    rows = [score_result(vless(server="8.8.4.4"), [100, 110, 120], 3, asn="AS1", country="US")]
    selected, summary = select_proxies(rows, target=150, min_publish=30)
    assert len(selected) == 1 and summary["publishable"] is False
