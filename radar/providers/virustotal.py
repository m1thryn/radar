from __future__ import annotations

import base64
from datetime import UTC, datetime

from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class VirusTotalProvider(Provider):
    name = "virustotal"
    supported_types = {"domain", "ip", "url", "md5", "sha1", "sha256"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.virustotal_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing VirusTotal API key",
            )

        try:
            response = await context.http.get(
                f"https://www.virustotal.com/api/v3/{_path(indicator)}",
                headers={"x-apikey": api_key},
            )
            if response.status_code == 401:
                status = AUTH_ERROR
            elif response.status_code == 429:
                status = RATE_LIMITED
            else:
                status = FAILED
            if response.status_code >= 400:
                error_data = _safe_json(response)
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=status,
                    summary={},
                    raw=error_data,
                    error=_error_message(
                        error_data, f"virustotal returned HTTP {response.status_code}"
                    ),
                )

            data = response.json()
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=SUCCESS,
                summary=_summary(indicator, data),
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


def _path(indicator: Indicator) -> str:
    if indicator.type == "domain":
        return f"domains/{indicator.normalized}"
    if indicator.type == "ip":
        return f"ip_addresses/{indicator.normalized}"
    if indicator.type == "url":
        encoded = base64.urlsafe_b64encode(indicator.normalized.encode()).decode().rstrip("=")
        return f"urls/{encoded}"
    return f"files/{indicator.normalized}"


def _summary(indicator: Indicator, data: dict) -> dict[str, object]:
    object_data = data.get("data", {})
    attrs = object_data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    total_votes = attrs.get("total_votes", {})
    summary = {
        "vt_id": object_data.get("id"),
        "vt_type": object_data.get("type"),
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "harmless": stats.get("harmless"),
        "undetected": stats.get("undetected"),
        "timeout": stats.get("timeout"),
        "detection_ratio": _detection_ratio(stats),
        "reputation": attrs.get("reputation"),
        "community_votes": total_votes,
        "tags": attrs.get("tags"),
        "last_analysis": _timestamp(attrs.get("last_analysis_date")),
        "last_modified": _timestamp(attrs.get("last_modification_date")),
    }
    if indicator.type == "domain":
        summary.update(_domain_summary(attrs))
    elif indicator.type == "ip":
        summary.update(_ip_summary(attrs))
    elif indicator.type in {"md5", "sha1", "sha256"}:
        summary.update(_file_summary(attrs))
    else:
        summary.update(_url_summary(attrs))
    return _compact(summary)


def _domain_summary(attrs: dict) -> dict[str, object]:
    return {
        "categories": attrs.get("categories"),
        "creation_date": _timestamp(attrs.get("creation_date")),
        "last_dns_records_date": _timestamp(attrs.get("last_dns_records_date")),
        "last_https_certificate_date": _timestamp(attrs.get("last_https_certificate_date")),
        "whois_date": _timestamp(attrs.get("whois_date")),
        "registrar": attrs.get("registrar"),
        "jarm": attrs.get("jarm"),
        "popularity_ranks": _popularity_ranks(attrs.get("popularity_ranks")),
        "last_dns_records": _dns_records(attrs.get("last_dns_records")),
        "favicon": attrs.get("favicon"),
    }


def _ip_summary(attrs: dict) -> dict[str, object]:
    return {
        "asn": attrs.get("asn"),
        "as_owner": attrs.get("as_owner"),
        "network": attrs.get("network"),
        "regional_internet_registry": attrs.get("regional_internet_registry"),
        "continent": attrs.get("continent"),
        "country": attrs.get("country"),
        "jarm": attrs.get("jarm"),
        "whois_date": _timestamp(attrs.get("whois_date")),
        "last_https_certificate_date": _timestamp(attrs.get("last_https_certificate_date")),
    }


def _file_summary(attrs: dict) -> dict[str, object]:
    threat = attrs.get("popular_threat_classification", {})
    return {
        "meaningful_name": attrs.get("meaningful_name"),
        "names": _limit(attrs.get("names"), 10),
        "type_description": attrs.get("type_description"),
        "type_tag": attrs.get("type_tag"),
        "magic": attrs.get("magic"),
        "size": attrs.get("size"),
        "md5": attrs.get("md5"),
        "sha1": attrs.get("sha1"),
        "sha256": attrs.get("sha256"),
        "ssdeep": attrs.get("ssdeep"),
        "tlsh": attrs.get("tlsh"),
        "vhash": attrs.get("vhash"),
        "authentihash": attrs.get("authentihash"),
        "imphash": attrs.get("pe_info", {}).get("imphash"),
        "creation_date": _timestamp(attrs.get("creation_date")),
        "first_submission": _timestamp(attrs.get("first_submission_date")),
        "last_submission": _timestamp(attrs.get("last_submission_date")),
        "times_submitted": attrs.get("times_submitted"),
        "unique_sources": attrs.get("unique_sources"),
        "downloadable": attrs.get("downloadable"),
        "capabilities": attrs.get("capabilities_tags"),
        "threat_names": _threat_names(threat),
        "sandbox_verdicts": _sandbox_verdicts(attrs.get("sandbox_verdicts")),
        "crowdsourced_ids": attrs.get("crowdsourced_ids_stats"),
        "packers": attrs.get("packers"),
        "signature_info": attrs.get("signature_info"),
        "trid": _limit(attrs.get("trid"), 5),
    }


def _url_summary(attrs: dict) -> dict[str, object]:
    return {
        "url": attrs.get("url"),
        "title": attrs.get("title"),
        "final_url": attrs.get("last_final_url"),
        "categories": attrs.get("categories"),
        "last_http_response_code": attrs.get("last_http_response_code"),
        "last_http_response_content_length": attrs.get("last_http_response_content_length"),
        "last_submission": _timestamp(attrs.get("last_submission_date")),
    }


def _detection_ratio(stats: dict) -> str | None:
    malicious = stats.get("malicious")
    suspicious = stats.get("suspicious")
    if malicious is None or suspicious is None:
        return None
    total = sum(value for value in stats.values() if isinstance(value, int))
    if total == 0:
        return "0/0"
    return f"{malicious + suspicious}/{total}"


def _timestamp(value: int | None) -> str | None:
    if not value:
        return None
    return datetime.fromtimestamp(value, tz=UTC).isoformat()


def _popularity_ranks(ranks: dict | None) -> list[dict[str, object]]:
    if not isinstance(ranks, dict):
        return []
    return [
        {
            "source": source,
            "rank": value.get("rank"),
            "timestamp": _timestamp(value.get("timestamp")),
        }
        for source, value in ranks.items()
        if isinstance(value, dict)
    ]


def _dns_records(records: list[dict] | None) -> list[dict[str, object]]:
    if not isinstance(records, list):
        return []
    cleaned = []
    for record in records[:25]:
        if not isinstance(record, dict):
            continue
        cleaned.append(
            _compact(
                {
                    "type": record.get("type"),
                    "ttl": record.get("ttl"),
                    "value": record.get("value"),
                    "priority": record.get("priority"),
                }
            )
        )
    return cleaned


def _threat_names(threat: dict) -> list[str]:
    names = threat.get("popular_threat_name") or []
    return [
        str(item.get("value")) for item in names if isinstance(item, dict) and item.get("value")
    ]


def _sandbox_verdicts(verdicts: dict | None) -> list[dict[str, object]]:
    if not isinstance(verdicts, dict):
        return []
    summaries = []
    for sandbox, verdict in verdicts.items():
        if not isinstance(verdict, dict):
            continue
        summaries.append(
            _compact(
                {
                    "sandbox": sandbox,
                    "category": verdict.get("category"),
                    "malware_classification": verdict.get("malware_classification"),
                    "malware_names": verdict.get("malware_names"),
                }
            )
        )
    return summaries


def _limit(value, max_items: int):
    if isinstance(value, list):
        return value[:max_items]
    return value


def _compact(data: dict) -> dict[str, object]:
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}


def _safe_json(response) -> dict | None:
    try:
        return response.json()
    except Exception:
        return None


def _error_message(data: dict | None, fallback: str) -> str:
    if not isinstance(data, dict):
        return fallback
    error = data.get("error")
    if isinstance(error, dict):
        message = error.get("message") or error.get("code")
        if message:
            return str(message)
    if data.get("message"):
        return str(data["message"])
    return fallback
