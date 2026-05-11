from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

_HASH_RE = re.compile(r"^[A-Fa-f0-9]{32}$|^[A-Fa-f0-9]{40}$|^[A-Fa-f0-9]{64}$")


def refang(value: str) -> str:
    cleaned = value.strip()
    cleaned = re.sub(r"[\[\(\{]\s*\.\s*[\]\)\}]", ".", cleaned)
    cleaned = re.sub(r"[\[\(\{]\s*\.", ".", cleaned)
    cleaned = re.sub(r"\.\s*[\]\)\}]", ".", cleaned)
    cleaned = re.sub(r"[\[\(\{]\s*://\s*[\]\)\}]", "://", cleaned)
    cleaned = re.sub(r"[\[\(\{]\s*:\s*[\]\)\}]", ":", cleaned)
    cleaned = re.sub(r"[\[\(\{]\s*:", ":", cleaned)
    cleaned = re.sub(r":\s*[\]\)\}]", ":", cleaned)
    cleaned = re.sub(r"(?i)^hxxps://", "https://", cleaned)
    cleaned = re.sub(r"(?i)^hxxp://", "http://", cleaned)
    return cleaned


def normalize_value(value: str) -> str:
    refanged = refang(value)
    compact_hash = re.sub(r"\s+", "", refanged)
    if _HASH_RE.fullmatch(compact_hash):
        return compact_hash.lower()

    parsed = urlsplit(refanged)
    if parsed.scheme and parsed.netloc:
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        return urlunsplit((scheme, netloc, parsed.path, parsed.query, parsed.fragment))

    return refanged.lower()
