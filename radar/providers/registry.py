from __future__ import annotations

from radar.config import Config
from radar.providers.base import Provider
from radar.providers.greynoise import GreyNoiseProvider
from radar.providers.ipapi import IPAPIProvider
from radar.providers.malwarebazaar import MalwareBazaarProvider
from radar.providers.pulsedive import PulsediveProvider
from radar.providers.rdap import RDAPProvider
from radar.providers.shodan import ShodanProvider
from radar.providers.urlhaus import URLhausProvider
from radar.providers.urlscan import URLScanProvider
from radar.providers.viewdns import ViewDNSProvider
from radar.providers.virustotal import VirusTotalProvider


def provider_catalog() -> list[Provider]:
    return [
        IPAPIProvider(),
        RDAPProvider(),
        GreyNoiseProvider(),
        MalwareBazaarProvider(),
        PulsediveProvider(),
        ShodanProvider(),
        URLhausProvider(),
        URLScanProvider(),
        ViewDNSProvider(),
        VirusTotalProvider(),
    ]


def build_providers(config: Config, names: list[str] | None = None) -> list[Provider]:
    providers = provider_catalog()
    if names:
        requested = {name.lower() for name in names}
        known = {provider.name.lower() for provider in providers}
        unknown = sorted(requested - known)
        if unknown:
            raise ValueError(f"unknown provider: {', '.join(unknown)}")
        providers = [provider for provider in providers if provider.name.lower() in requested]
    else:
        providers = [provider for provider in providers if _is_available(provider, config)]

    return providers


def _is_available(provider: Provider, config: Config) -> bool:
    if provider.name in {"ip-api", "rdap"}:
        return True
    if provider.name in {"malwarebazaar", "urlhaus"}:
        return bool(config.abusech_api_key)
    if provider.name == "greynoise":
        return bool(config.greynoise_api_key)
    if provider.name == "pulsedive":
        return bool(config.pulsedive_api_key)
    if provider.name == "shodan":
        return bool(config.shodan_api_key)
    if provider.name == "urlscan":
        return bool(config.urlscan_api_key)
    if provider.name == "viewdns":
        return bool(config.viewdns_api_key)
    if provider.name == "virustotal":
        return bool(config.virustotal_api_key)
    return False
