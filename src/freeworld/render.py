"""Render canonical proxies into Mihomo config, Clash client profile and base64 sub."""

from __future__ import annotations

import base64
from typing import Any

import yaml

from .models import Proxy
from .parse import to_uri

TEST_URL = "http://cp.cloudflare.com/generate_204"
# Three independent endpoints, one per round, so a single operator/endpoint
# outage does not mark every node dead. This follows the rotating-endpoint idea
# in patterniha/Free-Configs scripts/healthcheck.py.
TEST_URLS = (
    "http://cp.cloudflare.com/generate_204",
    "http://www.gstatic.com/generate_204",
    "http://captive.apple.com/hotspot-detect.html",
)


def _alpn(p: Proxy) -> list[str]:
    return [x for x in p.alpn.split(",") if x]


def to_mihomo(p: Proxy) -> dict[str, Any]:
    d: dict[str, Any] = {
        "name": p.name,
        "type": p.protocol,
        "server": p.server,
        "port": p.port,
        "udp": True,
    }
    if p.protocol == "ss":
        d["cipher"] = p.cipher
        d["password"] = p.credential
        return d
    if p.protocol == "vless":
        d["uuid"] = p.credential
        tls = p.security in ("tls", "reality")
        d["tls"] = tls
        if p.network != "tcp":
            d["network"] = p.network
        if p.flow:
            d["flow"] = p.flow
        if p.security == "reality":
            d["reality-opts"] = {"public-key": p.pbk, "short-id": p.sid}
    elif p.protocol == "vmess":
        d["uuid"] = p.credential
        d["alterId"] = p.alter_id
        d["cipher"] = p.cipher or "auto"
        tls = p.security == "tls"
        d["tls"] = tls
        if p.network != "tcp":
            d["network"] = p.network
    else:  # trojan
        d["password"] = p.credential
        tls = p.security in ("tls", "reality")
        if p.security == "reality":
            d["reality-opts"] = {"public-key": p.pbk, "short-id": p.sid}
        if p.network != "tcp":
            d["network"] = p.network

    if tls:
        if p.sni:
            layer = "sni" if p.protocol == "trojan" else "servername"
            d[layer] = p.sni
        if p.fp:
            d["client-fingerprint"] = p.fp
        if p.alpn:
            d["alpn"] = _alpn(p)
        d["skip-cert-verify"] = False

    if p.network == "ws":
        ws: dict[str, Any] = {"path": p.path or "/"}
        if p.host:
            ws["headers"] = {"Host": p.host}
        d["ws-opts"] = ws
    elif p.network == "grpc":
        d["grpc-opts"] = {"grpc-service-name": p.service_name}
    elif p.network == "xhttp":
        d["xhttp-opts"] = {
            "path": p.path or "/",
            "host": p.host or p.sni or p.server,
            "mode": p.mode or "auto",
        }
    return d


def test_config(proxies: list[Proxy], controller_port: int, secret: str, *, mode: str = "rule") -> dict[str, Any]:
    return {
        "mode": mode,
        "log-level": "warning",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{controller_port}",
        "secret": secret,
        "proxies": [to_mihomo(p) for p in proxies],
        "rules": ["MATCH,DIRECT"],
    }


def client_config(proxies: list[Proxy]) -> dict[str, Any]:
    names = [p.name for p in proxies]
    return {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "respect-rules": True,
            "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
            "proxy-server-nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
        },
        "proxies": [to_mihomo(p) for p in proxies],
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["Auto", *names]},
            {
                "name": "Auto",
                "type": "url-test",
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50,
                "proxies": names,
            },
        ],
        "rules": [
            "DOMAIN-SUFFIX,local,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "MATCH,PROXY",
        ],
    }


def dump_yaml(data: dict[str, Any], header: str = "") -> str:
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False, width=4096)
    return (header + body) if header else body


def render_clash(proxies: list[Proxy], header: str = "") -> str:
    return dump_yaml(client_config(proxies), header)


def render_sub(proxies: list[Proxy]) -> str:
    lines = [to_uri(p) for p in proxies]
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    return base64.b64encode(payload).decode("ascii")


def decode_sub(text: str) -> list[str]:
    raw = base64.b64decode(text.encode("ascii"))
    return [line for line in raw.decode("utf-8").splitlines() if line.strip()]


def uri_count(text: str) -> int:
    return len(decode_sub(text))
