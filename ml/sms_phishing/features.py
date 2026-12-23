"""Pure-Python SMS structural feature & token extractor for 1:1 parity with Java."""

from __future__ import annotations

import re

TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
URL_RE = re.compile(r"(https?://|www\.|[a-z0-9-]+\.(com|net|org|ru|xyz|tk|ly|co|info|top|in|uk)\b)", re.IGNORECASE)
PHONE_OR_CODE_RE = re.compile(r"\b\d{4,12}\b")

URGENCY_KEYWORDS = (
    "urgent", "immediately", "suspended", "verify", "claim", "prize", "winner",
    "won", "free", "click", "otp", "bank", "account", "expire", "expired",
    "blocked", "kyc", "reward", "cash", "txt", "reply", "call",
)

STRUCTURAL_FEATURE_NAMES = [
    "char_length",
    "digit_count",
    "uppercase_ratio",
    "exclamation_count",
    "currency_count",
    "has_url",
    "has_phone_or_shortcode",
    "urgency_keyword_count",
]


def tokenize_sms(text: str) -> list[str]:
    lower = (text or "").lower()
    unigrams = TOKEN_RE.findall(lower)
    bigrams = [f"{unigrams[i]} {unigrams[i + 1]}" for i in range(len(unigrams) - 1)]
    return unigrams + bigrams


def extract_sms_structural_features(raw_text: str) -> list[float]:
    text = raw_text or ""
    lower = text.lower()
    digits = sum(1 for ch in text if ch.isdigit())
    upper = sum(1 for ch in text if ch.isupper())
    alpha = sum(1 for ch in text if ch.isalpha())
    exclamations = text.count("!")
    currency = sum(text.count(sym) for sym in ("$", "£", "€", "₹"))
    has_url = 1.0 if URL_RE.search(text) else 0.0
    has_phone = 1.0 if PHONE_OR_CODE_RE.search(text) else 0.0

    tokens = set(TOKEN_RE.findall(lower))
    urgency_hits = sum(1 for kw in URGENCY_KEYWORDS if kw in tokens)

    return [
        float(len(text)),
        float(digits),
        float(upper) / float(max(1, alpha)),
        float(exclamations),
        float(currency),
        has_url,
        has_phone,
        float(urgency_hits),
    ]
