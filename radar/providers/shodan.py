from __future__ import annotations

from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class ShodanProvider(Provider):
    name = "shodan"
    supported_types = {"ip", "domain"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.shodan_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing Shodan API key",
            )

        try:
            if indicator.type == "ip":
                response = await context.http.get(
                    f"https://api.shodan.io/shodan/host/{indicator.normalized}",
                    params={"key": api_key},
                )
            else:
                response = await context.http.get(
                    f"https://api.shodan.io/dns/domain/{indicator.normalized}",
                    params={"key": api_key},
                )
            data = _safe_json(response)
            if response.status_code in {401, 403}:
                return _error(
                    indicator, AUTH_ERROR, _message(data, "shodan authentication failed"), data
                )
            if response.status_code == 429:
                return _error(
                    indicator, RATE_LIMITED, _message(data, "shodan rate limit exceeded"), data
                )
            if response.status_code == 404:
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=SUCCESS,
                    summary={"found": False, "message": _message(data, "not found in shodan")},
                    raw=data,
                )
            if response.status_code >= 400:
                return _error(
                    indicator,
                    FAILED,
                    _message(data, f"shodan returned HTTP {response.status_code}"),
                    data,
                )

            summary = _ip_summary(data) if indicator.type == "ip" else _domain_summary(data)
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=SUCCESS,
                summary=summary,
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


def _ip_summary(data: dict) -> dict[str, object]:
    services = _services(data.get("data"))
    return _compact(
        {
            "found": True,
            "ip": data.get("ip_str"),
            "asn": data.get("asn"),
            "org": data.get("org"),
            "isp": data.get("isp"),
            "os": data.get("os"),
            "country": data.get("country_name"),
            "country_code": data.get("country_code"),
            "region": data.get("region_code"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "hostnames": data.get("hostnames"),
            "domains": data.get("domains"),
            "ports": data.get("ports"),
            "tags": data.get("tags"),
            "vulns": _vulns(data.get("vulns")),
            "last_update": data.get("last_update"),
            "service_count": len(services),
            "services": services,
        }
    )


def _domain_summary(data: dict) -> dict[str, object]:
    raw_records = data.get("data") if isinstance(data.get("data"), list) else []
    records = _dns_records(data.get("data"))
    return _compact(
        {
            "found": True,
            "domain": data.get("domain"),
            "tags": data.get("tags"),
            "subdomain_count": len(data.get("subdomains") or []),
            "subdomains": (data.get("subdomains") or [])[:100],
            "record_count": len(raw_records),
            "records_shown": len(records),
            "records": records,
            "more": data.get("more"),
        }
    )


def _services(value: list[dict] | None) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    services = []
    for item in value[:50]:
        if not isinstance(item, dict):
            continue
        services.append(
            _compact(
                {
                    "port": item.get("port"),
                    "transport": item.get("transport"),
                    "product": item.get("product"),
                    "version": item.get("version"),
                    "module": (item.get("_shodan") or {}).get("module"),
                    "timestamp": item.get("timestamp"),
                    "hostnames": item.get("hostnames"),
                    "domains": item.get("domains"),
                    "ssl": _ssl(item.get("ssl")),
                    "http": _http(item.get("http")),
                    "vulns": _vulns(item.get("vulns")),
                }
            )
        )
    return services


def _ssl(value: dict | None) -> dict[str, object]:
    if not isinstance(value, dict):
        return {}
    cert = value.get("cert") or {}
    subject = cert.get("subject") or {}
    issuer = cert.get("issuer") or {}
    return _compact(
        {
            "cipher": value.get("cipher", {}).get("name")
            if isinstance(value.get("cipher"), dict)
            else value.get("cipher"),
            "subject_cn": subject.get("CN"),
            "issuer_cn": issuer.get("CN"),
            "expired": cert.get("expired"),
            "fingerprint": cert.get("fingerprint", {}).get("sha256")
            if isinstance(cert.get("fingerprint"), dict)
            else None,
        }
    )


def _http(value: dict | None) -> dict[str, object]:
    if not isinstance(value, dict):
        return {}
    return _compact(
        {
            "title": value.get("title"),
            "server": value.get("server"),
            "host": value.get("host"),
            "html_hash": value.get("html_hash"),
            "robots_hash": value.get("robots_hash"),
            "sitemap_hash": value.get("sitemap_hash"),
            "status": value.get("status"),
        }
    )


def _vulns(value) -> list[dict[str, object]]:
    if isinstance(value, dict):
        vulns = []
        for cve, details in list(value.items())[:50]:
            if isinstance(details, dict):
                vulns.append(
                    _compact(
                        {
                            "cve": cve,
                            "cvss": details.get("cvss"),
                            "verified": details.get("verified"),
                            "summary": details.get("summary"),
                        }
                    )
                )
            else:
                vulns.append({"cve": cve})
        return vulns
    if isinstance(value, list):
        return [{"cve": cve} for cve in value[:50]]
    return []


def _dns_records(value: list[dict] | None) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    records = []
    for record in value[:100]:
        if not isinstance(record, dict):
            continue
        records.append(
            _compact(
                {
                    "subdomain": record.get("subdomain"),
                    "type": record.get("type"),
                    "value": record.get("value"),
                    "last_seen": record.get("last_seen"),
                }
            )
        )
    return records


def _error(indicator: Indicator, status: str, error: str, raw: dict | None) -> ProviderResult:
    return ProviderResult(
        provider=ShodanProvider.name,
        indicator=indicator.normalized,
        status=status,
        summary={},
        raw=raw,
        error=error,
    )


def _safe_json(response) -> dict:
    try:
        return response.json()
    except Exception:
        return {}


def _message(data: dict, fallback: str) -> str:
    if isinstance(data, dict) and data.get("error"):
        return str(data["error"])
    return fallback


def _compact(data: dict) -> dict[str, object]:
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}
