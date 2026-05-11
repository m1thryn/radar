from __future__ import annotations

from abc import ABC, abstractmethod

from radar.core.models import Indicator, ProviderResult


class Provider(ABC):
    name: str
    supported_types: set[str]
    requires_api_key: bool = False
    priority: int = 100
    timeout_seconds: int = 10
    cache_ttl_seconds: int = 3600

    @abstractmethod
    async def enrich(self, indicator: Indicator, context) -> ProviderResult:
        raise NotImplementedError
