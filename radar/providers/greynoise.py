from __future__ import annotations

from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class GreyNoiseProvider(Provider):
    name = "greynoise"
    supported_types = {"ip"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.greynoise_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing GreyNoise API key",
            )

        try:
            response = await context.http.get(
                f"https://api.greynoise.io/v3/ip/{indicator.normalized}",
                headers={
                    "Accept": "application/json",
                    "key": api_key,
                },
            )
            data = _safe_json(response)
            if response.status_code == 401:
                return _error_result(indicator, AUTH_ERROR, "greynoise authentication failed", data)
            if response.status_code == 429:
                return _error_result(
                    indicator, RATE_LIMITED, _message(data, "greynoise rate limit exceeded"), data
                )
            if response.status_code == 404:
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=SUCCESS,
                    summary={
                        "found": False,
                        "noise": False,
                        "riot": False,
                        "message": _message(data, "ip not found in greynoise"),
                    },
                    raw=data,
                )
            if response.status_code >= 400:
                return _error_result(
                    indicator,
                    FAILED,
                    _message(data, f"greynoise returned HTTP {response.status_code}"),
                    data,
                )

            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=SUCCESS,
                summary=_summary(data),
                raw=data,
            )
        except Exception as exc:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=FAILED,
                summary={},
                error=str(exc),
            )


def _summary(data: dict) -> dict[str, object]:
    scanner = data.get("internet_scanner_intelligence") or {}
    business = data.get("business_service_intelligence") or {}
    metadata = scanner.get("metadata") or {}
    request_metadata = data.get("request_metadata") or {}
    raw_data = scanner.get("raw_data") or {}
    http = raw_data.get("http") or {}
    tls = raw_data.get("tls") or {}
    ssh = raw_data.get("ssh") or {}
    source = raw_data.get("source") or {}
    restricted = set(request_metadata.get("restricted_fields") or [])

    summary = {
        "ip": data.get("ip"),
        "found": _found(data),
        "noise": data.get("noise", scanner.get("found")),
        "riot": data.get("riot", business.get("found")),
        "classification": data.get("classification") or scanner.get("classification"),
        "actor": scanner.get("actor") or business.get("name") or data.get("name"),
        "business_service": business.get("name"),
        "business_category": business.get("category"),
        "business_trust_level": business.get("trust_level"),
        "business_explanation": business.get("explanation"),
        "first_seen": scanner.get("first_seen"),
        "last_seen": scanner.get("last_seen") or data.get("last_seen"),
        "last_seen_timestamp": scanner.get("last_seen_timestamp"),
        "spoofable": scanner.get("spoofable"),
        "bot": scanner.get("bot"),
        "vpn": scanner.get("vpn"),
        "vpn_service": scanner.get("vpn_service"),
        "tor": scanner.get("tor"),
        "cves": scanner.get("cves"),
        "tags": _tags(scanner),
        "asn": metadata.get("asn"),
        "organization": metadata.get("organization"),
        "domain": metadata.get("domain"),
        "rdns": metadata.get("rdns"),
        "rdns_parent": metadata.get("rdns_parent"),
        "rdns_validated": metadata.get("rdns_validated"),
        "source_country": metadata.get("source_country"),
        "source_country_code": metadata.get("source_country_code"),
        "source_region": metadata.get("region"),
        "source_city": metadata.get("source_city"),
        "source_latitude": _if_unrestricted(
            metadata.get("latitude"), "source_latitude", restricted
        ),
        "source_longitude": _if_unrestricted(
            metadata.get("longitude"), "source_longitude", restricted
        ),
        "source_category": metadata.get("category"),
        "os": metadata.get("os"),
        "sensor_count": metadata.get("sensor_count"),
        "sensor_hits": metadata.get("sensor_hits"),
        "destination_countries": metadata.get("destination_countries"),
        "destination_asns": metadata.get("destination_asns"),
        "datacenter": metadata.get("datacenter"),
        "carrier": metadata.get("carrier"),
        "mobile": metadata.get("mobile"),
        "single_destination": metadata.get("single_destination"),
        "scan": _scan(raw_data),
        "ja3": raw_data.get("ja3"),
        "hassh": raw_data.get("hassh"),
        "http_methods": http.get("method"),
        "http_paths": http.get("path"),
        "http_user_agents": http.get("useragent"),
        "http_request_headers": http.get("request_header"),
        "http_request_origins": http.get("request_origin"),
        "http_authorization_headers": http.get("request_authorization"),
        "http_cookie_keys": http.get("cookie_keys"),
        "http_cookies": http.get("request_cookies"),
        "http_body_md5": http.get("md5"),
        "tls_ciphers": tls.get("cipher"),
        "tls_ja4": tls.get("ja4"),
        "ssh_keys": ssh.get("key"),
        "source_bytes": _if_unrestricted(source.get("bytes"), "bytes", restricted),
        "restricted_fields": request_metadata.get("restricted_fields"),
        "link": data.get("link"),
        "message": data.get("message") or request_metadata.get("message"),
    }
    return {key: value for key, value in summary.items() if value not in (None, "", [])}


def _if_unrestricted(value, field: str, restricted: set[str]):
    if field in restricted:
        return None
    return value


def _found(data: dict) -> bool:
    if "noise" in data or "riot" in data:
        return bool(data.get("noise") or data.get("riot"))
    scanner = data.get("internet_scanner_intelligence") or {}
    business = data.get("business_service_intelligence") or {}
    return bool(scanner.get("found") or business.get("found"))


def _scan(raw_data: dict) -> list[dict[str, object]]:
    scans = []
    for scan in raw_data.get("scan") or []:
        if not isinstance(scan, dict):
            continue
        summary = {
            "port": scan.get("port"),
            "protocol": scan.get("protocol"),
            "application": scan.get("application"),
        }
        scans.append({key: value for key, value in summary.items() if value not in (None, "", [])})
    return scans


def _tags(scanner: dict) -> list[dict[str, object]]:
    tags = []
    for tag in scanner.get("tags") or []:
        if not isinstance(tag, dict):
            continue
        summary = {
            "name": tag.get("name") or tag.get("slug"),
            "category": tag.get("category"),
            "intention": tag.get("intention"),
            "recommend_block": tag.get("recommend_block"),
            "cves": tag.get("cves"),
            "references": tag.get("references"),
        }
        tags.append({key: value for key, value in summary.items() if value not in (None, "", [])})
    return tags


def _error_result(
    indicator: Indicator, status: str, error: str, raw: dict | None
) -> ProviderResult:
    return ProviderResult(
        provider=GreyNoiseProvider.name,
        indicator=indicator.normalized,
        status=status,
        summary={},
        raw=raw,
        error=error,
    )


def _safe_json(response) -> dict | None:
    try:
        return response.json()
    except Exception:
        return None


def _message(data: dict | None, fallback: str) -> str:
    if isinstance(data, dict) and data.get("message"):
        return str(data["message"])
    return fallback
