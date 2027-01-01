"""Parse flat Xray URIs, base64 subscriptions and Clash proxy dictionaries.

Downloaded content is treated strictly as data. Nothing is executed and only an
allow-list of proxy fields is kept.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from typing import Any, Iterable
from urllib.parse import parse_qs, quote, unquote, urlsplit, urlunsplit

import yaml

from .models import Proxy

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{42,44}$")
SID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")
FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
ALPN_ALLOWED = {"h2", "http/1.1"}
NETWORKS = {"tcp", "ws", "grpc", "xhttp"}
SS_CIPHERS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "xchacha20-ietf-poly1305",
}
XHTTP_MODES = {"auto", "packet-up", "stream-up", "stream-one"}


def first(q: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        values = q.get(key)
        if values and values[0] != "":
            return values[0]
    return default


def clean_host(value: Any) -> str:
    if value is None:
        raise ValueError("missing host")
    h = str(value).strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        raise ValueError("empty host")
    try:
        ip = ipaddress.ip_address(h)
        if not ip.is_global:
            raise ValueError("non-global ip")
        return str(ip)
    except ValueError as exc:
        if "non-global" in str(exc):
            raise
    h = h.rstrip(".").lower()
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("bad idna host") from exc
    if not DOMAIN_RE.fullmatch(h) or h.endswith((".local", ".localhost", ".invalid")):
        raise ValueError("invalid hostname")
    return h


def clean_sni(value: str, server: str) -> str:
    value = (value or "").strip().rstrip(".").lower()
    if value:
        try:
            candidate = clean_host(value)
        except ValueError:
            candidate = ""
        if candidate and not _is_ip(candidate):
            return candidate
    if server and not _is_ip(server):
        return server
    return ""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def clean_port(value: Any) -> int:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError("bad port") from exc
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    return port


def clean_network(value: str, protocol: str) -> str:
    raw = (value or "tcp").strip().lower()
    raw = {"": "tcp", "raw": "tcp", "websocket": "ws", "splithttp": "xhttp"}.get(raw, raw)
    if raw not in NETWORKS:
        raise ValueError(f"unsupported network {raw}")
    if protocol != "vless" and raw == "xhttp":
        raise ValueError("xhttp only supported for vless")
    return raw


def clean_security(value: str, protocol: str, pbk: str = "") -> str:
    raw = (value or "").strip().lower()
    if protocol == "trojan" and raw == "":
        raw = "tls"
    if raw in ("", "none", "false"):
        return "reality" if (protocol == "vless" and pbk) else "none"
    if raw == "tls":
        return "tls"
    if raw == "reality":
        return "reality"
    raise ValueError(f"unsupported security {raw}")


def clean_alpn(value: str) -> str:
    items = [x.strip().lower() for x in (value or "").split(",") if x.strip()]
    items = [x for x in items if x in ALPN_ALLOWED]
    return ",".join(dict.fromkeys(items))


def clean_fp(value: str, required: bool) -> str:
    v = (value or "").strip().lower()
    if v in FINGERPRINTS:
        return v
    return "chrome" if required else ""


def clean_path(value: str, default: str = "/") -> str:
    p = value or default
    if len(p) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in p):
        raise ValueError("bad path")
    return p


def clean_host_header(value: str) -> str:
    h = (value or "").strip().lower().rstrip(".")
    if not h:
        return ""
    # Host headers can include a port; keep a conservative allow-list.
    if len(h) > 255 or not re.fullmatch(r"[a-z0-9._:\[\]-]+", h):
        raise ValueError("bad host header")
    return h


def finalize(
    *,
    protocol: str,
    server: Any,
    port: Any,
    credential: str,
    security: str = "none",
    sni: str = "",
    network: str = "tcp",
    path: str = "",
    host: str = "",
    service_name: str = "",
    flow: str = "",
    pbk: str = "",
    sid: str = "",
    fp: str = "",
    alpn: str = "",
    mode: str = "",
    cipher: str = "",
    alter_id: int = 0,
) -> Proxy:
    protocol = protocol.lower()
    if protocol not in {"vless", "vmess", "trojan", "ss"}:
        raise ValueError("unsupported protocol")
    server = clean_host(server)
    port = clean_port(port)
    credential = (credential or "").strip()
    if not credential or len(credential) > 2048:
        raise ValueError("bad credential")
    network = clean_network(network, protocol)
    security = clean_security(security, protocol, pbk)
    pbk = (pbk or "").strip()
    sid = (sid or "").strip().lower()
    flow = (flow or "").strip()
    alpn = clean_alpn(alpn)
    cipher = (cipher or "").strip().lower()

    if protocol == "vless":
        if not UUID_RE.fullmatch(credential):
            raise ValueError("bad vless uuid")
        if security == "reality":
            if network not in ("tcp", "xhttp"):
                raise ValueError("reality network unsupported")
            if not PBK_RE.fullmatch(pbk) or not SID_RE.fullmatch(sid) or len(sid) % 2:
                raise ValueError("bad reality parameters")
            if network == "tcp" and not flow:
                flow = "xtls-rprx-vision"
        else:
            pbk, sid = "", ""
        if flow and (network != "tcp" or security not in ("tls", "reality")):
            raise ValueError("flow requires tcp plus tls/reality")
    elif protocol == "vmess":
        if not UUID_RE.fullmatch(credential):
            raise ValueError("bad vmess uuid")
        if security == "reality":
            raise ValueError("vmess reality unsupported")
        pbk, sid, flow = "", "", ""
        cipher = cipher or "auto"
        if cipher not in {"auto", "aes-128-gcm", "chacha20-poly1305", "none"}:
            raise ValueError("bad vmess cipher")
        alter_id = int(alter_id or 0)
        if not 0 <= alter_id <= 65535:
            raise ValueError("bad alter id")
    elif protocol == "trojan":
        if network not in ("tcp", "ws", "grpc"):
            raise ValueError("bad trojan network")
        if security == "reality" and network != "tcp":
            raise ValueError("trojan reality network unsupported")
        if security != "reality":
            pbk, sid = "", ""
        flow = ""
    else:  # shadowsocks
        if security != "none" or network != "tcp":
            raise ValueError("bad shadowsocks options")
        if cipher not in SS_CIPHERS or ":" in credential:
            raise ValueError("bad shadowsocks cipher")
        if len(credential) > 512:
            raise ValueError("bad shadowsocks password")
        pbk, sid, flow, sni, host, path, service_name, mode, alpn, fp = "", "", "", "", "", "", "", "", "", ""
        alter_id = 0

    if security in ("tls", "reality"):
        sni = clean_sni(sni or host, server)
        if not sni:
            raise ValueError("tls without sni")
        if security == "reality" and not PBK_RE.fullmatch(pbk):
            raise ValueError("bad reality public key")
    else:
        sni = ""

    path = clean_path(path) if network in ("ws", "xhttp") else ""
    host = clean_host_header(host) if network in ("ws", "xhttp") else ""
    if network == "ws":
        host = host or sni
    elif network == "xhttp":
        host = host or sni or server
        mode = (mode or "auto").strip().lower()
        if mode not in XHTTP_MODES:
            raise ValueError("bad xhttp mode")
    else:
        mode = ""
        if network == "grpc":
            service_name = (service_name or "").strip()
            if not service_name or len(service_name) > 256:
                raise ValueError("bad grpc service name")
            host = ""
        else:
            service_name = ""
            host = ""

    if network not in ("ws", "xhttp"):
        path = ""

    fp = clean_fp(fp, required=(security in ("tls", "reality")))
    if protocol in ("vmess", "ss"):
        fp = "" if protocol == "vmess" and security == "none" else fp

    proxy = Proxy(
        protocol=protocol,
        server=server,
        port=port,
        credential=credential,
        security=security,
        sni=sni,
        network=network,
        path=path,
        host=host,
        service_name=service_name,
        flow=flow,
        pbk=pbk,
        sid=sid,
        fp=fp,
        alpn=alpn,
        mode=mode,
        cipher=cipher,
        alter_id=alter_id,
    )
    return proxy.named()


def _netloc_parts(value: str) -> tuple[str, int]:
    """Parse host:port or [v6]:port without relying on urlsplit quirks."""
    if value.startswith("["):
        end = value.find("]")
        if end < 0 or end + 1 >= len(value) or value[end + 1] != ":":
            raise ValueError("bad bracket host")
        return value[1:end], clean_port(value[end + 2 :])
    if value.count(":") != 1:
        raise ValueError("bad host:port")
    host, port = value.rsplit(":", 1)
    return host, clean_port(port)


def _unquote_userinfo(raw: str) -> str:
    return unquote(raw)


def _parse_uri(line: str) -> Proxy:
    raw_line = line.strip()
    if not raw_line or raw_line.startswith("#") or "://" not in raw_line:
        raise ValueError("not a uri")
    scheme = raw_line.split("://", 1)[0].lower()
    if scheme == "vmess":
        return _parse_vmess(raw_line)
    if scheme == "ss":
        return _parse_ss(raw_line)

    u = urlsplit(raw_line)
    if u.scheme.lower() not in ("vless", "trojan"):
        raise ValueError("unsupported scheme")
    if not u.netloc or "@" not in u.netloc:
        raise ValueError("missing userinfo")
    userinfo, hostport = u.netloc.rsplit("@", 1)
    host, port = _netloc_parts(hostport)
    credential = _unquote_userinfo(userinfo)
    q = parse_qs(u.query, keep_blank_values=True)
    net = clean_network(first(q, "type", "network", default="tcp"), u.scheme.lower())
    security = first(q, "security", default="")
    pbk = first(q, "pbk", "publicKey", "public-key")
    sni = first(q, "sni", "peer", "serverName")
    path = first(q, "path")
    host_header = first(q, "host")
    service_name = first(q, "serviceName", "service_name", "service-name")
    if net == "grpc" and not service_name and path:
        service_name = path.lstrip("/")
    flow = first(q, "flow")
    sid = first(q, "sid", "shortId", "short-id")
    fp = first(q, "fp", "fingerprint")
    alpn = first(q, "alpn")
    mode = first(q, "mode")
    if u.scheme.lower() == "trojan":
        credential = credential or _unquote_userinfo(userinfo)
        security = security or "tls"
    return finalize(
        protocol=u.scheme.lower(),
        server=host,
        port=port,
        credential=credential,
        security=security,
        sni=sni,
        network=net,
        path=path,
        host=host_header,
        service_name=service_name,
        flow=flow,
        pbk=pbk,
        sid=sid,
        fp=fp,
        alpn=alpn,
        mode=mode,
    )


def _b64decode_text(value: str) -> str:
    compact = re.sub(r"\s+", "", value).replace("-", "+").replace("_", "/")
    compact += "=" * ((-len(compact)) % 4)
    raw = base64.b64decode(compact, validate=False)
    return raw.decode("utf-8", "strict")


def _parse_vmess(line: str) -> Proxy:
    payload = line.split("://", 1)[1].strip()
    if not payload:
        raise ValueError("empty vmess payload")
    try:
        data = json.loads(_b64decode_text(payload))
    except Exception as exc:
        raise ValueError("bad vmess json") from exc
    if not isinstance(data, dict):
        raise ValueError("vmess payload not object")
    host = data.get("add")
    port = data.get("port")
    credential = str(data.get("id", ""))
    aid = data.get("aid", 0)
    try:
        aid = int(aid or 0)
    except (TypeError, ValueError):
        aid = 0
    security = "tls" if str(data.get("tls", "")).lower() in ("tls", "1", "true") else "none"
    net = clean_network(str(data.get("net", "tcp")), "vmess")
    return finalize(
        protocol="vmess",
        server=host,
        port=port,
        credential=credential,
        security=security,
        sni=str(data.get("sni", "") or ""),
        network=net,
        path=str(data.get("path", "") or ""),
        host=str(data.get("host", "") or ""),
        service_name=str(data.get("serviceName", "") or data.get("service_name", "") or (str(data.get("path", "")).lstrip("/") if net == "grpc" else "")),
        fp=str(data.get("fp", "") or ""),
        alpn=str(data.get("alpn", "") or ""),
        cipher=str(data.get("scy", "auto") or "auto"),
        alter_id=aid,
    )


def _parse_ss(line: str) -> Proxy:
    body = line.split("://", 1)[1].strip()
    if not body:
        raise ValueError("empty ss")
    body, _, _fragment = body.partition("#")
    body, sep, query = body.partition("?")
    if sep and query:
        params = parse_qs(query, keep_blank_values=True)
        plugin = first(params, "plugin", "plugins")
        if plugin:
            raise ValueError("ss plugin unsupported")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        method_password = unquote(userinfo)
        if ":" not in method_password:
            method_password = _b64decode_text(method_password)
    else:
        decoded = _b64decode_text(body)
        if "@" not in decoded:
            raise ValueError("bad ss payload")
        userinfo, hostport = decoded.rsplit("@", 1)
        method_password = unquote(userinfo)
    if ":" not in method_password:
        raise ValueError("bad ss method")
    cipher, password = method_password.split(":", 1)
    host, port = _netloc_parts(hostport)
    return finalize(
        protocol="ss",
        server=host,
        port=port,
        credential=password,
        cipher=cipher,
    )


def _clash_proxy(data: dict[str, Any]) -> Proxy:
    if not isinstance(data, dict):
        raise ValueError("clash proxy not object")
    kind = str(data.get("type", "")).lower()
    if kind not in {"vless", "vmess", "trojan", "ss"}:
        raise ValueError("unsupported clash type")
    server = data.get("server")
    port = data.get("port")
    net = clean_network(str(data.get("network", "tcp") or "tcp"), kind)
    ws = data.get("ws-opts") if isinstance(data.get("ws-opts"), dict) else {}
    grpc = data.get("grpc-opts") if isinstance(data.get("grpc-opts"), dict) else {}
    xhttp = data.get("xhttp-opts") if isinstance(data.get("xhttp-opts"), dict) else {}
    reality = data.get("reality-opts") if isinstance(data.get("reality-opts"), dict) else {}
    headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
    host_header = headers.get("Host") or headers.get("host") or xhttp.get("host") or ""
    tls_flag = bool(data.get("tls"))
    security = "reality" if reality else ("tls" if tls_flag else "none")
    sni = str(data.get("servername") or data.get("sni") or "")
    path = str(ws.get("path") or xhttp.get("path") or data.get("path") or "")
    service_name = str(grpc.get("grpc-service-name") or data.get("serviceName") or "")
    alpn_raw = data.get("alpn")
    if isinstance(alpn_raw, list):
        alpn = ",".join(str(x) for x in alpn_raw)
    else:
        alpn = str(alpn_raw or "")
    if kind == "vless":
        return finalize(
            protocol="vless", server=server, port=port, credential=str(data.get("uuid", "")),
            security=security, sni=sni, network=net, path=path, host=str(host_header),
            service_name=service_name, flow=str(data.get("flow") or ""),
            pbk=str(reality.get("public-key") or reality.get("publicKey") or ""),
            sid=str(reality.get("short-id") or reality.get("shortId") or ""),
            fp=str(data.get("client-fingerprint") or ""), alpn=alpn,
            mode=str(xhttp.get("mode") or ""),
        )
    if kind == "vmess":
        return finalize(
            protocol="vmess", server=server, port=port, credential=str(data.get("uuid", "")),
            security=security, sni=sni, network=net, path=path, host=str(host_header),
            service_name=service_name, fp=str(data.get("client-fingerprint") or ""), alpn=alpn,
            cipher=str(data.get("cipher") or "auto"), alter_id=int(data.get("alterId") or data.get("alter-id") or 0),
        )
    if kind == "trojan":
        return finalize(
            protocol="trojan", server=server, port=port, credential=str(data.get("password", "")),
            security=security, sni=sni, network=net, path=path, host=str(host_header),
            service_name=service_name,
            pbk=str(reality.get("public-key") or reality.get("publicKey") or ""),
            sid=str(reality.get("short-id") or reality.get("shortId") or ""),
            fp=str(data.get("client-fingerprint") or ""), alpn=alpn,
        )
    return finalize(
        protocol="ss", server=server, port=port, credential=str(data.get("password", "")),
        cipher=str(data.get("cipher") or ""),
    )


def parse_entry(entry: str | dict[str, Any]) -> Proxy:
    if isinstance(entry, dict):
        return _clash_proxy(entry)
    return _parse_uri(str(entry))


def decode_subscription(raw: bytes, fmt: str = "auto", *, max_items: int = 1000) -> tuple[list[str | dict[str, Any]], str]:
    """Return raw entries (URI strings or Clash dicts) and detected format."""
    text = raw.decode("utf-8-sig", "ignore")
    fmt = (fmt or "auto").lower()
    if fmt == "auto":
        if re.search(r"(?m)^\s*proxies\s*:", text):
            fmt = "clash"
        elif any("://" in line for line in text.splitlines()[:40] if not line.startswith("#")):
            fmt = "plain"
        else:
            fmt = "base64"
    if fmt == "clash":
        data = yaml.safe_load(text)
        if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
            raise ValueError("clash source has no proxies list")
        return [x for x in data["proxies"][:max_items] if isinstance(x, dict)], "clash"
    if fmt in ("plain", "uri", "list"):
        entries = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            if "://" in line:
                entries.append(line)
            if len(entries) >= max_items:
                break
        return entries, "plain"
    if fmt == "base64":
        compact = "".join(line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
        if not compact:
            raise ValueError("empty base64 source")
        try:
            decoded = _b64decode_text(compact)
        except Exception as exc:
            raise ValueError("bad base64 subscription") from exc
        entries = []
        for line in decoded.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "://" in line:
                entries.append(line)
            if len(entries) >= max_items:
                break
        return entries, "base64"
    raise ValueError(f"unknown format {fmt}")


def _render_host(server: str) -> str:
    return f"[{server}]" if ":" in server else server


def _query(pairs: Iterable[tuple[str, str]]) -> str:
    return "&".join(f"{quote(str(k), safe='')}={quote(str(v), safe='')}" for k, v in pairs if v not in (None, ""))


def to_uri(proxy: Proxy) -> str:
    p = proxy.named()
    if p.protocol == "vless":
        pairs: list[tuple[str, str]] = [("encryption", "none"), ("security", p.security)]
        if p.sni:
            pairs.append(("sni", p.sni))
        if p.fp:
            pairs.append(("fp", p.fp))
        if p.security == "reality":
            pairs.extend([("pbk", p.pbk), ("sid", p.sid)])
        if p.flow:
            pairs.append(("flow", p.flow))
        pairs.append(("type", p.network))
        if p.path:
            pairs.append(("path", p.path))
        if p.host:
            pairs.append(("host", p.host))
        if p.service_name:
            pairs.append(("serviceName", p.service_name))
        if p.mode:
            pairs.append(("mode", p.mode))
        if p.alpn:
            pairs.append(("alpn", p.alpn))
        return f"vless://{quote(p.credential, safe='')}@{_render_host(p.server)}:{p.port}?{_query(pairs)}#{quote(p.name, safe='')}"
    if p.protocol == "trojan":
        pairs = [("security", p.security)]
        if p.sni:
            pairs.append(("sni", p.sni))
        if p.fp:
            pairs.append(("fp", p.fp))
        if p.security == "reality":
            pairs.extend([("pbk", p.pbk), ("sid", p.sid)])
        pairs.append(("type", p.network))
        if p.path:
            pairs.append(("path", p.path))
        if p.host:
            pairs.append(("host", p.host))
        if p.service_name:
            pairs.append(("serviceName", p.service_name))
        if p.alpn:
            pairs.append(("alpn", p.alpn))
        return f"trojan://{quote(p.credential, safe='')}@{_render_host(p.server)}:{p.port}?{_query(pairs)}#{quote(p.name, safe='')}"
    if p.protocol == "vmess":
        obj = {
            "v": "2", "ps": p.name, "add": p.server, "port": str(p.port), "id": p.credential,
            "aid": str(p.alter_id), "scy": p.cipher or "auto", "net": p.network, "type": "none",
            "host": p.host, "path": p.path if p.network != "grpc" else "",
            "tls": "tls" if p.security == "tls" else "", "sni": p.sni, "alpn": p.alpn, "fp": p.fp,
        }
        if p.network == "grpc":
            obj["path"] = p.service_name
        token = base64.b64encode(json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode()).decode()
        return f"vmess://{token}"
    # shadowsocks SIP002
    userinfo = base64.urlsafe_b64encode(f"{p.cipher}:{p.credential}".encode()).decode().rstrip("=")
    return f"ss://{userinfo}@{_render_host(p.server)}:{p.port}#{quote(p.name, safe='')}"
