import base64
import json

import pytest

from freeworld.parse import decode_subscription, parse_entry, to_uri

PBK = "a" * 43


def test_vless_reality_roundtrip():
    uri = (
        "vless://11111111-2222-4333-8444-555555555555@8.8.8.8:443"
        f"?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk={PBK}&sid=ab12"
        "&flow=xtls-rprx-vision&type=raw#source-remark"
    )
    p = parse_entry(uri)
    assert p.protocol == "vless"
    assert p.network == "tcp"
    assert p.security == "reality"
    assert p.sni == "www.microsoft.com"
    assert p.flow == "xtls-rprx-vision"
    assert p.server == "8.8.8.8"
    assert p.name.startswith("fw-vless-")
    # Re-parsing our own render is canonical and remark-independent.
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()


def test_vless_ws_and_xhttp():
    ws = (
        "vless://11111111-2222-4333-8444-555555555555@example.com:443"
        "?encryption=none&security=tls&sni=edge.example.com&type=ws&path=%2Fchat&host=cdn.example.com#ws"
    )
    p = parse_entry(ws)
    assert (p.network, p.path, p.host, p.sni) == ("ws", "/chat", "cdn.example.com", "edge.example.com")
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()

    xhttp = (
        "vless://11111111-2222-4333-8444-555555555555@1.1.1.1:443"
        "?encryption=none&security=tls&sni=t.example.com&type=xhttp&path=%2Fx&host=h.example.com&mode=auto#x"
    )
    p = parse_entry(xhttp)
    assert (p.network, p.path, p.host, p.mode) == ("xhttp", "/x", "h.example.com", "auto")
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()


def test_vmess_json():
    obj = {
        "v": "2", "ps": "old remark", "add": "9.9.9.9", "port": "443",
        "id": "11111111-2222-4333-8444-555555555555", "aid": "0", "scy": "auto",
        "net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws",
        "tls": "tls", "sni": "edge.example.com",
    }
    token = base64.b64encode(json.dumps(obj).encode()).decode()
    p = parse_entry("vmess://" + token)
    assert p.protocol == "vmess"
    assert p.security == "tls"
    assert (p.network, p.path, p.host, p.sni) == ("ws", "/ws", "cdn.example.com", "edge.example.com")
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()


def test_trojan_with_password_and_reality():
    tls = "trojan://p%40ss@example.org:443?sni=example.org&type=grpc&serviceName=svc#x"
    p = parse_entry(tls)
    assert p.credential == "p@ss"
    assert p.security == "tls"
    assert (p.network, p.service_name) == ("grpc", "svc")
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()

    reality = (
        "trojan://secret@8.8.4.4:443?security=reality&sni=www.apple.com"
        f"&pbk={PBK}&sid=01&fp=chrome&type=tcp#r"
    )
    p = parse_entry(reality)
    assert p.security == "reality"
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()


def test_shadowsocks_sip002_and_plugin_rejected():
    userinfo = base64.urlsafe_b64encode(b"2022-blake3-aes-256-gcm:p@ss").decode().rstrip("=")
    uri = f"ss://{userinfo}@1.0.0.1:8388#node"
    p = parse_entry(uri)
    assert p.cipher == "2022-blake3-aes-256-gcm"
    assert p.credential == "p@ss"
    assert parse_entry(to_uri(p)).canonical_key() == p.canonical_key()
    with pytest.raises(ValueError):
        parse_entry(f"ss://{userinfo}@1.0.0.1:8388?plugin=obfs-local%3Bobfs%3Dhttp#node")


def test_invalid_entries_are_rejected():
    good_uuid = "11111111-2222-4333-8444-555555555555"
    bad = [
        f"vless://{good_uuid}@127.0.0.1:443?security=tls&sni=example.com&type=tcp#private-ip",
        f"vless://{good_uuid}@10.0.0.1:443?security=tls&sni=example.com&type=tcp#private-ip",
        f"vless://{good_uuid}@8.8.8.8:443?security=tls&type=tcp#ip-without-sni",
        f"vless://not-a-uuid@8.8.8.8:443?security=reality&sni=example.com&pbk={PBK}&sid=01#bad-uuid",
        f"vless://{good_uuid}@8.8.8.8:443?security=reality&sni=example.com&pbk=short&sid=01#bad-pbk",
        "hysteria2://pass@example.com:443?sni=example.com#unsupported",
        "not a uri",
    ]
    for line in bad:
        with pytest.raises(ValueError):
            parse_entry(line)


def test_clash_dict_and_subscription_decode():
    node = {
        "name": "x", "type": "vless", "server": "8.8.8.8", "port": 443,
        "uuid": "11111111-2222-4333-8444-555555555555", "tls": True,
        "servername": "www.cloudflare.com", "network": "xhttp",
        "xhttp-opts": {"path": "/x", "host": "edge.example.com", "mode": "auto"},
        "client-fingerprint": "chrome",
    }
    p = parse_entry(node)
    assert p.network == "xhttp" and p.security == "tls"
    plain = "vless://11111111-2222-4333-8444-555555555555@8.8.8.8:443?security=tls&sni=example.com&type=tcp#a\n"
    entries, fmt = decode_subscription(plain.encode(), "auto")
    assert fmt == "plain" and len(entries) == 1
    b64 = base64.b64encode(plain.encode()).decode()
    entries, fmt = decode_subscription(b64.encode(), "auto")
    assert fmt == "base64" and len(entries) == 1
    clash = ("proxies:\n  - " + json.dumps(node).replace('"', "'") + "\n").encode()
    entries, fmt = decode_subscription(clash, "auto")
    assert fmt == "clash" and isinstance(entries[0], dict) and entries[0]["type"] == "vless"
