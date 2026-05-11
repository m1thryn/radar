from __future__ import annotations

import json

from radar.core.models import AggregatedResult


def render_json(result: AggregatedResult, include_raw: bool = False) -> str:
    return json.dumps(result.to_dict(include_raw=include_raw), indent=2, sort_keys=True)
