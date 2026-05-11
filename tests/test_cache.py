from radar.cache.sqlite import SQLiteCache
from radar.core.models import Indicator, ProviderResult


def test_cache_set_get_marks_cached(tmp_path):
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    indicator = Indicator(value="evil.com", type="domain", normalized="evil.com")
    result = ProviderResult(
        provider="rdap", indicator="evil.com", status="success", summary={"registrar": "Example"}
    )

    cache.set("rdap", indicator, result, ttl=60)
    cached = cache.get("rdap", indicator)

    assert cached is not None
    assert cached.cached is True
    assert cached.summary["registrar"] == "Example"


def test_cache_expiration(tmp_path):
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    indicator = Indicator(value="evil.com", type="domain", normalized="evil.com")
    result = ProviderResult(provider="rdap", indicator="evil.com", status="success", summary={})

    cache.set("rdap", indicator, result, ttl=-1)

    assert cache.get("rdap", indicator) is None
