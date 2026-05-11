from __future__ import annotations

import asyncio

from radar.core.models import FAILED, SUCCESS, AggregatedResult, Indicator, ProviderResult


class EnrichmentEngine:
    def __init__(self, providers, context, use_cache: bool = True):
        self.providers = list(providers)
        self.context = context
        self.use_cache = use_cache

    async def enrich(self, indicator: Indicator) -> AggregatedResult:
        providers = self.select_providers(indicator)
        self.context.log(
            "info", "Selected providers: " + ", ".join(provider.name for provider in providers)
        )
        results = await asyncio.gather(
            *[self.run_provider(provider, indicator) for provider in providers],
            return_exceptions=False,
        )
        return AggregatedResult(indicator=indicator, results=results)

    def select_providers(self, indicator: Indicator):
        selected = [
            provider for provider in self.providers if indicator.type in provider.supported_types
        ]
        return sorted(selected, key=lambda provider: provider.priority)

    async def run_provider(self, provider, indicator: Indicator) -> ProviderResult:
        if self.use_cache:
            cached = self.context.cache.get(provider.name, indicator)
            if cached:
                self.context.log(
                    "info", f"Cache hit: {provider.name}:{indicator.type}:{indicator.normalized}"
                )
                return cached
            self.context.log(
                "info", f"Cache miss: {provider.name}:{indicator.type}:{indicator.normalized}"
            )

        try:
            result = await asyncio.wait_for(
                provider.enrich(indicator, self.context),
                timeout=provider.timeout_seconds,
            )
        except TimeoutError:
            return ProviderResult(
                provider=provider.name,
                indicator=indicator.normalized,
                status=FAILED,
                summary={},
                error="provider timed out",
            )
        except Exception as exc:
            return ProviderResult(
                provider=provider.name,
                indicator=indicator.normalized,
                status=FAILED,
                summary={},
                error=str(exc),
            )

        if self.use_cache and result.status == SUCCESS:
            self.context.cache.set(provider.name, indicator, result, ttl=provider.cache_ttl_seconds)

        return result
