from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

Status = str

SUCCESS = "success"
FAILED = "failed"
SKIPPED = "skipped"
RATE_LIMITED = "rate_limited"
AUTH_ERROR = "auth_error"

ALLOWED_STATUSES = {SUCCESS, FAILED, SKIPPED, RATE_LIMITED, AUTH_ERROR}


@dataclass(frozen=True)
class Indicator:
    value: str
    type: str
    normalized: str


@dataclass
class ProviderResult:
    provider: str
    indicator: str
    status: Status
    summary: dict[str, Any]
    raw: dict[str, Any] | None = None
    error: str | None = None
    cached: bool = False

    def to_dict(self, include_raw: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if not include_raw:
            data.pop("raw", None)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProviderResult:
        return cls(
            provider=str(data["provider"]),
            indicator=str(data["indicator"]),
            status=str(data["status"]),
            summary=dict(data.get("summary") or {}),
            raw=data.get("raw"),
            error=data.get("error"),
            cached=bool(data.get("cached", False)),
        )


@dataclass
class AggregatedResult:
    indicator: Indicator
    results: list[ProviderResult] = field(default_factory=list)

    def to_dict(self, include_raw: bool = True) -> dict[str, Any]:
        return {
            "indicator": asdict(self.indicator),
            "results": [result.to_dict(include_raw=include_raw) for result in self.results],
        }
