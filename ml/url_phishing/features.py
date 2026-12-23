"""Pure-Python lexical URL feature extractor designed for 1:1 parity with Java."""

from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = frozenset({
    "ru", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work",
    "click", "link", "info", "biz", "pw", "cc", "su", "ws", "icu", "buzz",
})

FREE_HOST_SUFFIXES = (
    "firebaseapp.com",
    "web.app",
    "herokuapp.com",
    "blogspot.com",
    "wordpress.com",
    "github.io",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "000webhostapp.com",
    "duckdns.org",
    "ngrok.io",
)

SUSPICIOUS_TOKENS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "bank", "paypal", "wallet", "auth", "password", "billing", "invoice",
    "unlock", "support", "service", "webscr", "recover",
)

SHORTENER_HOSTS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "tiny.cc", "rb.gy", "cutt.ly", "shorturl.at",
})

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "is_https",
    "is_http",
    "has_ip_host",
    "has_at_symbol",
    "has_double_slash_in_path",
    "dot_count",
    "hyphen_count_host",
    "digit_count_url",
    "digit_ratio_url",
    "special_char_count",
    "subdomain_count",
    "tld_length",
    "is_suspicious_tld",
    "is_free_host_suffix",
    "is_url_shortener",
    "suspicious_token_count",
    "host_entropy",
    "has_punycode",
    "has_non_standard_port",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    return ent


def _is_ip_address(host: str) -> bool:
    if not host:
        return False
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def extract_url_features(raw_url: str) -> list[float]:
    url = (raw_url or "").strip()
    lower = url.lower()

    # Ensure urlparse recognizes host even if scheme was omitted
    to_parse = lower if "://" in lower else f"http://{lower}"
    parsed = urlparse(to_parse)
    scheme = parsed.scheme if "://" in lower else ""
    netloc = parsed.netloc
    # Strip userinfo if present
    host_port = netloc.split("@")[-1]
    port = None
    if ":" in host_port and not host_port.startswith("["):
        host, port_str = host_port.rsplit(":", 1)
        if port_str.isdigit():
            port = int(port_str)
    else:
        host = host_port
    host = host.strip("[]").rstrip(".")

    path = parsed.path or ""
    query = parsed.query or ""

    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if len(labels) >= 2 else ""
    subdomain_count = max(0, len(labels) - 2)

    digit_count = sum(1 for ch in url if ch.isdigit())
    special_chars = sum(1 for ch in url if ch in "-_?=&%$!~*+,;@")
    susp_tokens = sum(1 for tok in SUSPICIOUS_TOKENS if tok in lower)

    is_free_host = 1.0 if any(
        host == suf or host.endswith("." + suf) for suf in FREE_HOST_SUFFIXES
    ) else 0.0
    is_shortener = 1.0 if host in SHORTENER_HOSTS else 0.0
    has_non_std_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    return [
        float(len(url)),
        float(len(host)),
        float(len(path)),
        float(len(query)),
        1.0 if scheme == "https" else 0.0,
        1.0 if scheme == "http" else 0.0,
        1.0 if _is_ip_address(host) else 0.0,
        1.0 if "@" in url else 0.0,
        1.0 if "//" in path else 0.0,
        float(url.count(".")),
        float(host.count("-")),
        float(digit_count),
        float(digit_count) / float(max(1, len(url))),
        float(special_chars),
        float(subdomain_count),
        float(len(tld)),
        1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        is_free_host,
        is_shortener,
        float(susp_tokens),
        shannon_entropy(host),
        1.0 if "xn--" in host else 0.0,
        has_non_std_port,
    ]
