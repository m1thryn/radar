from __future__ import annotations

from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class PulsediveProvider(Provider):
    name = "pulsedive"
    supported_types = {"ip", "domain", "url"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.pulsedive_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing Pulsedive API key",
            )

        try:
            response = await context.http.get(
                "https://pulsedive.com/api/indicator.php",
                params={
                    "indicator": indicator.normalized,
                    "schema": "1",
                    "pretty": "0",
                    "key": api_key,
                },
            )
            data = _safe_json(response)
            if response.status_code in {401, 403}:
                return _error(
                    indicator, AUTH_ERROR, _message(data, "pulsedive authentication failed"), data
                )
            if response.status_code == 429:
                return _error(
                    indicator, RATE_LIMITED, _message(data, "pulsedive rate limit exceeded"), data
                )
            if response.status_code >= 400:
                return _error(
                    indicator,
                    FAILED,
                    _message(data, f"pulsedive returned HTTP {response.status_code}"),
                    data,
                )
            if data.get("error"):
                return _error(indicator, FAILED, str(data["error"]), data)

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
    return _compact(
        {
            "iid": data.get("iid"),
            "indicator": data.get("indicator"),
            "type": data.get("type"),
            "risk": data.get("risk"),
            "risk_recommended": data.get("risk_recommended"),
            "risk_factors": _risk_factors(data.get("riskfactors") or data.get("risk_factors")),
            "manual_risk": data.get("manualrisk"),
            "retired": data.get("retired"),
            "stamp_added": data.get("stamp_added"),
            "stamp_updated": data.get("stamp_updated"),
            "stamp_seen": data.get("stamp_seen"),
            "stamp_retired": data.get("stamp_retired"),
            "summary": data.get("summary"),
            "attributes": _attributes(data.get("attributes")),
            "threats": _threats(data.get("threats")),
            "feeds": _feeds(data.get("feeds")),
            "properties": _properties(data.get("properties")),
            "redirects": _values(data.get("redirects")),
            "ports": _values(data.get("ports")),
            "technologies": _values(data.get("technologies")),
            "geo": _geo(data),
        }
    )


def _risk_factors(value) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    factors = []
    for factor in value[:25]:
        if isinstance(factor, dict):
            factors.append(_compact(factor))
        elif factor not in (None, ""):
            factors.append({"value": factor})
    return factors


def _threats(value) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    threats = []
    for threat in value[:25]:
        if not isinstance(threat, dict):
            continue
        threats.append(
            _compact(
                {
                    "name": threat.get("threat") or threat.get("name"),
                    "category": threat.get("category"),
                    "risk": threat.get("risk"),
                    "retired": threat.get("retired"),
                    "tid": threat.get("tid"),
                }
            )
        )
    return threats


def _feeds(value) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    feeds = []
    for feed in value[:25]:
        if not isinstance(feed, dict):
            continue
        feeds.append(
            _compact(
                {
                    "name": feed.get("feed") or feed.get("name"),
                    "category": feed.get("category"),
                    "risk": feed.get("risk"),
                    "fid": feed.get("fid"),
                }
            )
        )
    return feeds


def _properties(value) -> list[dict[str, object]]:
    if isinstance(value, dict):
        properties = []
        for group, items in value.items():
            if isinstance(items, list):
                for item in items[:10]:
                    properties.append(_property(group, item))
            else:
                properties.append(_property(group, items))
        return [item for item in properties[:50] if item]
    if isinstance(value, list):
        return [_property(None, item) for item in value[:50] if _property(None, item)]
    return []


def _attributes(value) -> list[dict[str, object]]:
    if isinstance(value, dict):
        attributes = []
        for category, items in value.items():
            if isinstance(items, list):
                for item in items[:25]:
                    attributes.append(_compact({"category": category, "value": item}))
            elif items not in (None, "", [], {}):
                attributes.append(_compact({"category": category, "value": items}))
        return attributes[:100]
    if isinstance(value, list):
        return [{"value": item} for item in value[:100] if item not in (None, "")]
    return []


def _property(group: str | None, value) -> dict[str, object]:
    if isinstance(value, dict):
        return _compact(
            {
                "group": group or value.get("group") or value.get("type"),
                "name": value.get("name") or value.get("key"),
                "value": value.get("value"),
                "latest": value.get("latest"),
                "stamp_seen": value.get("stamp_seen"),
            }
        )
    if value not in (None, ""):
        return _compact({"group": group, "value": value})
    return {}


def _values(value):
    if isinstance(value, list):
        return value[:50]
    if isinstance(value, dict):
        return _compact(value)
    return value


def _geo(data: dict) -> dict[str, object]:
    return _compact(
        {
            "country": data.get("country"),
            "country_code": data.get("countrycode") or data.get("country_code"),
            "region": data.get("region"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "asn": data.get("asn"),
            "organization": data.get("organization"),
        }
    )


def _error(indicator: Indicator, status: str, error: str, raw: dict | None) -> ProviderResult:
    return ProviderResult(
        provider=PulsediveProvider.name,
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
