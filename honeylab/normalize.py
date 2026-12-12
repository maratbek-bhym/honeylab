from __future__ import annotations

import hashlib
import ipaddress
import re

_URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>|;&)]+", re.IGNORECASE)
_SSH_KEY = re.compile(
    r"\b(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/]{20,}={0,3}"
)
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*-----|$)", re.DOTALL)
_HASH = re.compile(
    r"(?<![0-9a-zA-Z])(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-zA-Z])",
    re.IGNORECASE,
)
_CRYPT = re.compile(r"\$(?:1|2[aby]|5|6|y)\$[./0-9A-Za-z$=,]{8,}")
_B64 = re.compile(
    r"(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*\d)"
    r"[A-Za-z0-9+/]{40,}={0,2}"
)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:]{2,39}(?![0-9A-Za-z:.])")


def _ip(match: re.Match[str]) -> str:
    text = match.group(0)
    if ":" in text and text.count(":") < 2:
        return text
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    return "<IP>"


def text_hash(normalized: str) -> str:
    return hashlib.sha256(normalized.encode()).hexdigest()


def normalize(command: str) -> str:
    text = _URL.sub("<URL>", command)
    text = _PEM.sub("<KEY>", text)
    text = _SSH_KEY.sub(r"\1 <KEY>", text)
    text = _CRYPT.sub("<HASH>", text)
    text = _HASH.sub("<HASH>", text)
    text = _B64.sub("<KEY>", text)
    text = _IPV4.sub(_ip, text)
    text = _IPV6.sub(_ip, text)
    return " ".join(text.split())
