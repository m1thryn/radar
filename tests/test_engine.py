import asyncio

import pytest

from radar.core.models import FAILED, SUCCESS, Indicator, ProviderResult
from radar.engine import EnrichmentEngine


class NullCache:
    def get(self, provider_name, indicator):
        return None

    def set(self, provider_name, indicator, result, ttl):
        self.saved = result


class Context:
    def __init__(self):
        self.cache = NullCache()
        self.events = []

    def log(self, level, message):
        self.events.append((level, message))


class GoodProvider:
    name = "good"
    supported_types = {"domain"}
    priority = 20
    timeout_seconds = 1
    cache_ttl_seconds = 60

    async def enrich(self, indicator, context):
        return ProviderResult(
            provider=self.name, indicator=indicator.normalized, status=SUCCESS, summary={"ok": True}
        )


class FailingProvider(GoodProvider):
    name = "failing"
    priority = 10

    async def enrich(self, indicator, context):
        raise RuntimeError("boom")


class SlowProvider(GoodProvider):
    name = "slow"
    timeout_seconds = 0.01

    async def enrich(self, indicator, context):
        await asyncio.sleep(1)
        return ProviderResult(
            provider=self.name, indicator=indicator.normalized, status=SUCCESS, summary={}
        )


@pytest.mark.asyncio
async def test_engine_selects_by_type_and_priority():
    indicator = Indicator(value="evil.com", type="domain", normalized="evil.com")
    engine = EnrichmentEngine([GoodProvider(), FailingProvider()], Context(), use_cache=False)

    assert [provider.name for provider in engine.select_providers(indicator)] == ["failing", "good"]


@pytest.mark.asyncio
async def test_engine_converts_exceptions_to_failed_results():
    indicator = Indicator(value="evil.com", type="domain", normalized="evil.com")
    result = await EnrichmentEngine([FailingProvider()], Context(), use_cache=False).enrich(
        indicator
    )

    assert result.results[0].status == FAILED
    assert result.results[0].error == "boom"


@pytest.mark.asyncio
async def test_engine_converts_timeout_to_failed_result():
    indicator = Indicator(value="evil.com", type="domain", normalized="evil.com")
    result = await EnrichmentEngine([SlowProvider()], Context(), use_cache=False).enrich(indicator)

    assert result.results[0].status == FAILED
    assert result.results[0].error == "provider timed out"
