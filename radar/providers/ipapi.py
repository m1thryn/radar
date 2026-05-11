from __future__ import annotations

from radar.core.models import FAILED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class IPAPIProvider(Provider):
    name = "ip-api"
    supported_types = {"ip"}
    priority = 10
    timeout_seconds = 10
    cache_ttl_seconds = 3600

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        try:
            response = await context.http.get(
                f"http://ip-api.com/json/{indicator.normalized}",
                params={
                    "fields": (
                        "status,message,continent,country,countryCode,regionName,city,zip,"
                        "lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query"
                    )
                },
            )
            response.raise_for_status()
            data = response.json()
            if data.get("status") != "success":
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=FAILED,
                    summary={},
                    raw=data,
                    error=data.get("message", "ip-api lookup failed"),
                )

            summary = {
                "ip": data.get("query"),
                "continent": data.get("continent"),
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "postal_code": data.get("zip"),
                "timezone": data.get("timezone"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "asn": data.get("as"),
                "as_name": data.get("asname"),
                "mobile": data.get("mobile"),
                "proxy": data.get("proxy"),
                "hosting": data.get("hosting"),
            }
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=SUCCESS,
                summary={key: value for key, value in summary.items() if value is not None},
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
