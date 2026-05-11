from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from radar.core.models import Indicator, ProviderResult


class SQLiteCache:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def _init(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_cache (
                    cache_key TEXT PRIMARY KEY,
                    result_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """
            )

    def get(self, provider_name: str, indicator: Indicator) -> ProviderResult | None:
        key = cache_key(provider_name, indicator)
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT result_json, expires_at FROM provider_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            result_json, expires_at = row
            if expires_at <= now:
                conn.execute("DELETE FROM provider_cache WHERE cache_key = ?", (key,))
                return None
        result = ProviderResult.from_dict(json.loads(result_json))
        result.cached = True
        return result

    def set(
        self, provider_name: str, indicator: Indicator, result: ProviderResult, ttl: int
    ) -> None:
        now = int(time.time())
        payload = result.to_dict()
        payload["cached"] = False
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO provider_cache (cache_key, result_json, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    result_json = excluded.result_json,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                """,
                (cache_key(provider_name, indicator), json.dumps(payload), now, now + ttl),
            )


def cache_key(provider_name: str, indicator: Indicator) -> str:
    return f"{provider_name}:{indicator.type}:{indicator.normalized}"
