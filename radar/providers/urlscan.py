from __future__ import annotations

from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class URLScanProvider(Provider):
    name = "urlscan"
    supported_types = {"domain", "ip", "url", "sha256"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600
    result_limit = 10

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.urlscan_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing urlscan API key",
            )

        try:
            response = await context.http.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": _query(indicator), "size": str(self.result_limit)},
                headers={"API-Key": api_key},
            )
            data = _safe_json(response)
            if response.status_code in {401, 403}:
                return _error(
                    indicator, AUTH_ERROR, _message(data, "urlscan authentication failed"), data
                )
            if response.status_code == 429:
                return _error(
                    indicator, RATE_LIMITED, _message(data, "urlscan rate limit exceeded"), data
                )
            if response.status_code >= 400:
                return _error(
                    indicator,
                    FAILED,
                    _message(data, f"urlscan returned HTTP {response.status_code}"),
                    data,
                )

            results = _results(data.get("results"))
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=SUCCESS,
                summary=_compact(
                    {
                        "found": bool(results),
                        "result_count": _total(data.get("total")),
                        "results_shown": len(results),
                        "results": results,
                    }
                ),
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


def _query(indicator: Indicator) -> str:
    value = _escape_query_value(indicator.normalized)
    if indicator.type == "domain":
        return f"domain:{value}"
    if indicator.type == "ip":
        return f"ip:{value}"
    if indicator.type == "sha256":
        return f"hash:{value}"
    return f'page.url:"{value}" OR task.url:"{value}"'


def _escape_query_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _results(value) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    results = []
    for item in value[: URLScanProvider.result_limit]:
        if not isinstance(item, dict):
            continue
        task = item.get("task") if isinstance(item.get("task"), dict) else {}
        page = item.get("page") if isinstance(item.get("page"), dict) else {}
        stats = item.get("stats") if isinstance(item.get("stats"), dict) else {}
        verdicts = item.get("verdicts") if isinstance(item.get("verdicts"), dict) else {}
        overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
        results.append(
            _compact(
                {
                    "scan_id": item.get("_id"),
                    "date": task.get("time"),
                    "submitted_url": task.get("url"),
                    "page_url": page.get("url"),
                    "domain": page.get("domain"),
                    "ip": page.get("ip"),
                    "asn": page.get("asn"),
                    "country": page.get("country"),
                    "status": page.get("status"),
                    "title": page.get("title"),
                    "server": page.get("server"),
                    "requests": stats.get("requests"),
                    "unique_ips": stats.get("uniqIPs"),
                    "malicious": overall.get("malicious"),
                    "score": overall.get("score"),
                    "result": item.get("result"),
                    "screenshot": item.get("screenshot"),
                }
            )
        )
    return results


def _total(value) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, dict):
        total = value.get("value")
        return total if isinstance(total, int) else None
    return None


def _error(indicator: Indicator, status: str, error: str, raw: dict | None) -> ProviderResult:
    return ProviderResult(
        provider=URLScanProvider.name,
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
    if isinstance(data, dict):
        message = data.get("message") or data.get("description") or data.get("error")
        if message:
            return str(message)
    return fallback


def _compact(data: dict) -> dict[str, object]:
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}
