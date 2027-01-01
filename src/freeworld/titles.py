"""Subscription display titles (ASCII, safe for HTTP headers) and slugs."""

from __future__ import annotations

import re

ALL_TITLE = "InternetLabs: Free World"
PROTOCOLS = ("vless", "trojan", "vmess", "ss")

COUNTRY_NAMES = {
    "AE": "UAE", "AL": "Albania", "AR": "Argentina", "AT": "Austria", "AU": "Australia",
    "BD": "Bangladesh", "BE": "Belgium", "BG": "Bulgaria", "BR": "Brazil", "BY": "Belarus",
    "CA": "Canada", "CH": "Switzerland", "CL": "Chile", "CN": "China", "CO": "Colombia",
    "CZ": "Czechia", "DE": "Germany", "DK": "Denmark", "EE": "Estonia", "EG": "Egypt",
    "ES": "Spain", "FI": "Finland", "FR": "France", "GB": "UK", "GE": "Georgia",
    "GR": "Greece", "HK": "Hong Kong", "HR": "Croatia", "HU": "Hungary", "ID": "Indonesia",
    "IE": "Ireland", "IL": "Israel", "IN": "India", "IQ": "Iraq", "IT": "Italy",
    "JP": "Japan", "KR": "South Korea", "KZ": "Kazakhstan", "LT": "Lithuania",
    "LU": "Luxembourg", "LV": "Latvia", "MD": "Moldova", "MX": "Mexico", "MY": "Malaysia",
    "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NZ": "New Zealand", "PA": "Panama",
    "PH": "Philippines", "PL": "Poland", "PT": "Portugal", "RO": "Romania", "RS": "Serbia",
    "RU": "Russia", "SA": "Saudi Arabia", "SE": "Sweden", "SG": "Singapore", "TH": "Thailand",
    "TR": "Turkey", "TW": "Taiwan", "UA": "Ukraine", "US": "USA", "VN": "Vietnam",
    "XX": "Other",
}


def country_name(cc: str) -> str:
    return COUNTRY_NAMES.get(cc.upper(), cc.upper())


def country_title(cc: str) -> str:
    return f"InternetLabs: {country_name(cc)}"


def protocol_title(proto: str) -> str:
    labels = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "ss": "Shadowsocks"}
    return f"InternetLabs: {labels.get(proto, proto.upper())}"


def both_title(cc: str, proto: str) -> str:
    labels = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "ss": "Shadowsocks"}
    return f"InternetLabs: {country_name(cc)} - {labels.get(proto, proto.upper())}"


def slug(title: str) -> str:
    value = re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-")
    return value or "InternetLabs"
