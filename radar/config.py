from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "radar" / "radar.env"
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "radar" / "provider_cache.sqlite3"


@dataclass
class RuntimeContext:
    cache: Any
    http: Any
    config: Config
    verbose: bool = False
    events: list[tuple[str, str]] = field(default_factory=list)

    def log(self, level: str, message: str) -> None:
        self.events.append((level, message))


@dataclass(frozen=True)
class Config:
    virustotal_api_key: str | None = None
    viewdns_api_key: str | None = None
    greynoise_api_key: str | None = None
    abusech_api_key: str | None = None
    pulsedive_api_key: str | None = None
    shodan_api_key: str | None = None
    urlscan_api_key: str | None = None
    cache_path: Path = DEFAULT_CACHE_PATH
    config_path: Path = DEFAULT_CONFIG_PATH

    @classmethod
    def from_env(cls) -> Config:
        config_path = Path(os.getenv("RADAR_CONFIG_PATH", str(cls.config_path))).expanduser()
        file_values = _load_env_file(config_path)
        virustotal_api_key = os.getenv("RADAR_VIRUSTOTAL_KEY") or file_values.get(
            "RADAR_VIRUSTOTAL_KEY"
        )
        viewdns_api_key = os.getenv("RADAR_VIEWDNS_KEY") or file_values.get("RADAR_VIEWDNS_KEY")
        greynoise_api_key = os.getenv("RADAR_GREYNOISE_KEY") or file_values.get(
            "RADAR_GREYNOISE_KEY"
        )
        abusech_api_key = os.getenv("RADAR_ABUSECH_KEY") or file_values.get("RADAR_ABUSECH_KEY")
        pulsedive_api_key = os.getenv("RADAR_PULSEDIVE_KEY") or file_values.get(
            "RADAR_PULSEDIVE_KEY"
        )
        shodan_api_key = os.getenv("RADAR_SHODAN_KEY") or file_values.get("RADAR_SHODAN_KEY")
        urlscan_api_key = os.getenv("RADAR_URLSCAN_KEY") or file_values.get("RADAR_URLSCAN_KEY")
        cache_path = os.getenv("RADAR_CACHE_PATH") or file_values.get("RADAR_CACHE_PATH")
        return cls(
            virustotal_api_key=virustotal_api_key,
            viewdns_api_key=viewdns_api_key,
            greynoise_api_key=greynoise_api_key,
            abusech_api_key=abusech_api_key,
            pulsedive_api_key=pulsedive_api_key,
            shodan_api_key=shodan_api_key,
            urlscan_api_key=urlscan_api_key,
            cache_path=Path(cache_path).expanduser() if cache_path else cls.cache_path,
            config_path=config_path,
        )


def _load_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}

    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if not key:
            continue
        values[key] = _clean_env_value(value)
    return values


def _clean_env_value(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {"'", '"'}:
        return cleaned[1:-1]
    return cleaned
