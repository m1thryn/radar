from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from radar.core.models import Indicator
from radar.core.normalize import normalize_value

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


def classify(value: str) -> Indicator:
    normalized = normalize_value(value)

    try:
        ipaddress.ip_address(normalized)
        return Indicator(value=value, type="ip", normalized=normalized)
    except ValueError:
        pass

    parsed = urlsplit(normalized)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return Indicator(value=value, type="url", normalized=normalized)

    if re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", normalized):
        return Indicator(value=value, type=_HASH_TYPES[len(normalized)], normalized=normalized)

    if _DOMAIN_RE.fullmatch(normalized):
        return Indicator(value=value, type="domain", normalized=normalized)

    raise ValueError(f"unsupported indicator: {value}")
