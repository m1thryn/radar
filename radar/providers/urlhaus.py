from __future__ import annotations

from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class URLhausProvider(Provider):
    name = "urlhaus"
    supported_types = {"domain", "ip", "url", "md5", "sha256"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.abusech_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing URLhaus API key",
            )

        try:
            endpoint, payload = _request(indicator)
            response = await context.http.post(
                f"https://urlhaus-api.abuse.ch/v1/{endpoint}/",
                data=payload,
                headers={"Auth-Key": api_key},
            )
            data = _safe_json(response)
            if response.status_code == 401:
                return _error(indicator, AUTH_ERROR, "urlhaus authentication failed", data)
            if response.status_code == 429:
                return _error(indicator, RATE_LIMITED, "urlhaus rate limit exceeded", data)
            if response.status_code >= 400:
                return _error(
                    indicator, FAILED, f"urlhaus returned HTTP {response.status_code}", data
                )

            query_status = data.get("query_status")
            if query_status == "no_results":
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=SUCCESS,
                    summary={"found": False, "query_status": query_status},
                    raw=data,
                )
            if query_status != "ok":
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=FAILED,
                    summary={},
                    raw=data,
                    error=str(query_status or "urlhaus lookup failed"),
                )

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


def _request(indicator: Indicator) -> tuple[str, dict[str, str]]:
    if indicator.type == "url":
        return "url", {"url": indicator.normalized}
    if indicator.type in {"domain", "ip"}:
        return "host", {"host": indicator.normalized}
    if indicator.type == "md5":
        return "payload", {"md5_hash": indicator.normalized}
    return "payload", {"sha256_hash": indicator.normalized}


def _summary(indicator: Indicator, data: dict) -> dict[str, object]:
    if indicator.type == "url":
        return _url_summary(data)
    if indicator.type in {"domain", "ip"}:
        return _host_summary(data)
    return _payload_summary(data)


def _url_summary(data: dict) -> dict[str, object]:
    payloads = _payloads(data.get("payloads"))
    return _compact(
        {
            "found": True,
            "query_status": data.get("query_status"),
            "url_id": data.get("id"),
            "url": data.get("url"),
            "urlhaus_reference": data.get("urlhaus_reference"),
            "url_status": data.get("url_status"),
            "host": data.get("host"),
            "date_added": data.get("date_added"),
            "last_online": data.get("last_online"),
            "threat": data.get("threat"),
            "blacklists": data.get("blacklists"),
            "reporter": data.get("reporter"),
            "larted": data.get("larted"),
            "takedown_time_seconds": data.get("takedown_time_seconds"),
            "tags": data.get("tags"),
            "payload_count": len(payloads),
            "payloads": payloads,
        }
    )


def _host_summary(data: dict) -> dict[str, object]:
    urls = _urls(data.get("urls"))
    return _compact(
        {
            "found": True,
            "query_status": data.get("query_status"),
            "host": data.get("host"),
            "urlhaus_reference": data.get("urlhaus_reference"),
            "first_seen": data.get("firstseen"),
            "url_count": data.get("url_count"),
            "blacklists": data.get("blacklists"),
            "urls_shown": len(urls),
            "urls": urls,
        }
    )


def _payload_summary(data: dict) -> dict[str, object]:
    urls = _payload_urls(data.get("urls"))
    return _compact(
        {
            "found": True,
            "query_status": data.get("query_status"),
            "md5": data.get("md5_hash"),
            "sha256": data.get("sha256_hash"),
            "file_type": data.get("file_type"),
            "file_size": data.get("file_size"),
            "signature": data.get("signature"),
            "first_seen": data.get("firstseen"),
            "last_seen": data.get("lastseen"),
            "url_count": data.get("url_count"),
            "urlhaus_download": data.get("urlhaus_download"),
            "virustotal": data.get("virustotal"),
            "imphash": data.get("imphash"),
            "ssdeep": data.get("ssdeep"),
            "tlsh": data.get("tlsh"),
            "magika": data.get("magika"),
            "urls_shown": len(urls),
            "urls": urls,
        }
    )


def _payloads(value: list[dict] | None) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    payloads = []
    for payload in value[:25]:
        if not isinstance(payload, dict):
            continue
        payloads.append(
            _compact(
                {
                    "first_seen": payload.get("firstseen"),
                    "filename": payload.get("filename"),
                    "file_type": payload.get("file_type"),
                    "response_size": payload.get("response_size"),
                    "md5": payload.get("response_md5"),
                    "sha256": payload.get("response_sha256"),
                    "signature": payload.get("signature"),
                    "virustotal": payload.get("virustotal"),
                    "imphash": payload.get("imphash"),
                    "ssdeep": payload.get("ssdeep"),
                    "tlsh": payload.get("tlsh"),
                    "magika": payload.get("magika"),
                    "download": payload.get("urlhaus_download"),
                }
            )
        )
    return payloads


def _urls(value: list[dict] | None) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    urls = []
    for url in value[:50]:
        if not isinstance(url, dict):
            continue
        urls.append(
            _compact(
                {
                    "id": url.get("id") or url.get("url_id"),
                    "url": url.get("url"),
                    "status": url.get("url_status"),
                    "date_added": url.get("date_added") or url.get("dateadded"),
                    "threat": url.get("threat"),
                    "reporter": url.get("reporter"),
                    "tags": url.get("tags"),
                    "reference": url.get("urlhaus_reference"),
                }
            )
        )
    return urls


def _payload_urls(value: list[dict] | None) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    urls = []
    for url in value[:50]:
        if not isinstance(url, dict):
            continue
        urls.append(
            _compact(
                {
                    "url_id": url.get("url_id"),
                    "url": url.get("url"),
                    "status": url.get("url_status"),
                    "reference": url.get("urlhaus_reference"),
                    "filename": url.get("filename"),
                    "first_seen": url.get("firstseen"),
                    "last_seen": url.get("lastseen"),
                }
            )
        )
    return urls


def _error(indicator: Indicator, status: str, error: str, raw: dict | None) -> ProviderResult:
    return ProviderResult(
        provider=URLhausProvider.name,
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


def _compact(data: dict) -> dict[str, object]:
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}
