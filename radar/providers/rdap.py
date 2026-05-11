from __future__ import annotations

from radar.core.models import FAILED, SUCCESS, Indicator, ProviderResult
from radar.providers.base import Provider


class RDAPProvider(Provider):
    name = "rdap"
    supported_types = {"domain", "ip"}
    priority = 10
    timeout_seconds = 10
    cache_ttl_seconds = 86400

    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        path = "domain" if indicator.type == "domain" else "ip"
        try:
            response = await context.http.get(f"https://rdap.org/{path}/{indicator.normalized}")
            if response.status_code == 404:
                return ProviderResult(
                    provider=self.name,
                    indicator=indicator.normalized,
                    status=FAILED,
                    summary={},
                    error="rdap record not found",
                )
            response.raise_for_status()
            data = response.json()
            summary = {
                "handle": data.get("handle"),
                "name": data.get("name") or data.get("ldhName"),
                "registrar": _registrar_name(data),
                "country": data.get("country"),
                "status": data.get("status"),
                "created": _event_date(data, "registration"),
                "updated": _event_date(data, "last changed"),
                "expires": _event_date(data, "expiration"),
                "nameservers": _nameservers(data),
                "start_address": data.get("startAddress"),
                "end_address": data.get("endAddress"),
                "ip_version": data.get("ipVersion"),
                "parent_handle": data.get("parentHandle"),
                "entities": _entity_summaries(data),
                "notices": _notice_titles(data),
            }
            return ProviderResult(
                provider=self.name,
                indicator=indicator.normalized,
                status=SUCCESS,
                summary={key: value for key, value in summary.items() if value},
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


def _registrar_name(data: dict) -> str | None:
    for entity in data.get("entities", []):
        roles = set(entity.get("roles", []))
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray", [])
        if len(vcard) < 2:
            continue
        for item in vcard[1]:
            if item and item[0] == "fn":
                return item[3]
    return None


def _event_date(data: dict, action: str) -> str | None:
    for event in data.get("events", []):
        if event.get("eventAction") == action:
            return event.get("eventDate")
    return None


def _nameservers(data: dict) -> list[str]:
    nameservers = []
    for nameserver in data.get("nameservers", []):
        name = nameserver.get("ldhName") or nameserver.get("unicodeName")
        if name:
            nameservers.append(name)
    return nameservers


def _entity_summaries(data: dict) -> list[dict[str, object]]:
    summaries = []
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        name = _vcard_name(entity) or entity.get("handle")
        if name or roles:
            summaries.append(
                {
                    "name": name,
                    "roles": roles,
                }
            )
    return summaries


def _vcard_name(entity: dict) -> str | None:
    vcard = entity.get("vcardArray", [])
    if len(vcard) < 2:
        return None
    for item in vcard[1]:
        if item and item[0] == "fn":
            return item[3]
    return None


def _notice_titles(data: dict) -> list[str]:
    titles = []
    for notice in data.get("notices", []):
        title = notice.get("title")
        if title:
            titles.append(title)
    return titles
