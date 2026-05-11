from __future__ import annotations

import asyncio

from radar.core.models import AUTH_ERROR, FAILED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class ViewDNSProvider(Provider):
    name = "viewdns"
    supported_types = {"domain", "ip"}
    requires_api_key = True
    priority = 50
    timeout_seconds = 10
    cache_ttl_seconds = 3600
    max_summary_records = 100
    max_summary_domains = 50

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        api_key = context.config.viewdns_api_key
        if not api_key:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=AUTH_ERROR,
                summary={},
                error="missing ViewDNS API key",
            )

        try:
            if indicator.type == "domain":
                return await self._enrich_domain(indicator, context, api_key)
            return await self._enrich_ip(indicator, context, api_key)
        except Exception as exc:
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=FAILED,
                summary={},
                error=str(exc),
            )

    async def _enrich_domain(self, indicator: Indicator, context, api_key: str) -> ProviderResult:
        data = await _get_json(
            context,
            "https://api.viewdns.info/dnsrecord/",
            {
                "domain": indicator.normalized,
                "recordtype": "ANY",
                "apikey": api_key,
                "output": "json",
            },
        )
        error = _api_error(data)
        if error:
            return _failed(indicator, error, data)

        records = _dns_records(data)
        displayed_records = records[: self.max_summary_records]
        return ProviderResult(
            provider=self.name,
            indicator=indicator.normalized,
            status=SUCCESS,
            summary={
                "record_count": len(records),
                "records_shown": len(displayed_records),
                "records": displayed_records,
            },
            raw=data,
        )

    async def _enrich_ip(self, indicator: Indicator, context, api_key: str) -> ProviderResult:
        reverse_dns_data, reverse_ip_data = await asyncio.gather(
            _get_json(
                context,
                "https://api.viewdns.info/reversedns/",
                {
                    "ip": indicator.normalized,
                    "apikey": api_key,
                    "output": "json",
                },
            ),
            _get_json(
                context,
                "https://api.viewdns.info/reverseip/",
                {
                    "host": indicator.normalized,
                    "apikey": api_key,
                    "output": "json",
                },
            ),
        )
        reverse_dns_error = _api_error(reverse_dns_data)
        reverse_ip_error = _api_error(reverse_ip_data)
        if reverse_dns_error and reverse_ip_error:
            return _failed(
                indicator,
                f"reverse DNS failed: {reverse_dns_error}; reverse IP failed: {reverse_ip_error}",
                {"reversedns": reverse_dns_data, "reverseip": reverse_ip_data},
            )

        domains = _reverse_ip_domains(reverse_ip_data) if not reverse_ip_error else []
        summary = {
            "reverse_dns": _reverse_dns_value(reverse_dns_data) if not reverse_dns_error else None,
            "reverse_dns_error": reverse_dns_error,
            "reverse_ip_domain_count": _reverse_ip_domain_count(reverse_ip_data)
            if not reverse_ip_error
            else None,
            "reverse_ip_domains_shown": min(len(domains), self.max_summary_domains),
            "reverse_ip_domains": domains[: self.max_summary_domains],
            "reverse_ip_error": reverse_ip_error,
        }
        return ProviderResult(
            provider=self.name,
            indicator=indicator.normalized,
            status=SUCCESS,
            summary={key: value for key, value in summary.items() if value not in (None, "", [])},
            raw={"reversedns": reverse_dns_data, "reverseip": reverse_ip_data},
        )


async def _get_json(context, url: str, params: dict[str, str]) -> dict:
    response = await context.http.get(url, params=params)
    response.raise_for_status()
    return response.json()


def _api_error(data: dict) -> str | None:
    response = data.get("response")
    if isinstance(response, dict):
        error = response.get("error") or response.get("Error")
        if error:
            return str(error)
    error = data.get("error") or data.get("Error")
    if error:
        return str(error)
    return None


def _dns_records(data: dict) -> list[dict[str, str]]:
    records = data.get("response", {}).get("records", [])
    return [_compact(record) for record in records if isinstance(record, dict)]


def _reverse_dns_value(data: dict) -> str | None:
    value = data.get("response", {}).get("rdns")
    return str(value) if value else None


def _reverse_ip_domain_count(data: dict) -> str | None:
    value = data.get("response", {}).get("domain_count")
    return str(value) if value is not None else None


def _reverse_ip_domains(data: dict) -> list[dict[str, str]]:
    domains = data.get("response", {}).get("domains", [])
    return [_compact(domain) for domain in domains if isinstance(domain, dict)]


def _compact(data: dict) -> dict[str, str]:
    return {str(key): str(value) for key, value in data.items() if value not in (None, "")}


def _failed(indicator: Indicator, error: str, raw: dict) -> ProviderResult:
    return ProviderResult(
        provider=ViewDNSProvider.name,
        indicator=indicator.normalized,
        status=FAILED,
        summary={},
        raw=raw,
        error=error,
    )
