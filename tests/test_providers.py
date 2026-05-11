import pytest

from radar.config import Config, RuntimeContext
from radar.core.models import AUTH_ERROR, FAILED, RATE_LIMITED, SUCCESS, Indicator, ProviderResult
from radar.providers.greynoise import GreyNoiseProvider
from radar.providers.ipapi import IPAPIProvider
from radar.providers.malwarebazaar import MalwareBazaarProvider
from radar.providers.pulsedive import PulsediveProvider
from radar.providers.rdap import RDAPProvider
from radar.providers.registry import build_providers
from radar.providers.shodan import ShodanProvider
from radar.providers.urlhaus import URLhausProvider
from radar.providers.urlscan import URLScanProvider
from radar.providers.viewdns import ViewDNSProvider
from radar.providers.virustotal import VirusTotalProvider


class DummyCache:
    pass


class DummyHTTP:
    pass


class FakeResponse:
    def __init__(self, data, status_code=200):
        self._data = data
        self.status_code = status_code

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeHTTP:
    def __init__(self, response):
        self.response = response
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class SequenceHTTP:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def test_virustotal_disabled_without_api_key():
    providers = build_providers(Config(virustotal_api_key=None))
    assert [provider.name for provider in providers] == ["ip-api", "rdap"]


def test_virustotal_enabled_with_api_key():
    providers = build_providers(Config(virustotal_api_key="key"))
    assert "virustotal" in [provider.name for provider in providers]


def test_viewdns_enabled_with_api_key():
    providers = build_providers(Config(viewdns_api_key="key"))
    assert "viewdns" in [provider.name for provider in providers]


def test_greynoise_enabled_with_api_key():
    providers = build_providers(Config(greynoise_api_key="key"))
    assert "greynoise" in [provider.name for provider in providers]


def test_malwarebazaar_enabled_with_api_key():
    providers = build_providers(Config(abusech_api_key="key"))
    assert "malwarebazaar" in [provider.name for provider in providers]
    assert "urlhaus" in [provider.name for provider in providers]


def test_pulsedive_enabled_with_api_key():
    providers = build_providers(Config(pulsedive_api_key="key"))
    assert "pulsedive" in [provider.name for provider in providers]


def test_shodan_enabled_with_api_key():
    providers = build_providers(Config(shodan_api_key="key"))
    assert "shodan" in [provider.name for provider in providers]


def test_urlscan_enabled_with_api_key():
    providers = build_providers(Config(urlscan_api_key="key"))
    assert "urlscan" in [provider.name for provider in providers]


def test_requested_provider_is_returned_without_api_key():
    providers = build_providers(Config(), names=["virustotal"])
    assert [provider.name for provider in providers] == ["virustotal"]


def test_unknown_provider_name_is_rejected():
    with pytest.raises(ValueError, match="unknown provider: nope"):
        build_providers(Config(), names=["nope"])


@pytest.mark.asyncio
async def test_virustotal_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(virustotal_api_key=None)
    )
    indicator = Indicator(value="evil.com", type="domain", normalized="evil.com")

    result = await VirusTotalProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_urlscan_missing_key_contract():
    context = RuntimeContext(cache=DummyCache(), http=DummyHTTP(), config=Config())
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await URLScanProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_urlscan_search_summary():
    data = {
        "total": 1,
        "results": [
            {
                "_id": "scan-id",
                "task": {
                    "time": "2026-05-11T12:00:00.000Z",
                    "url": "https://example.com/login",
                },
                "page": {
                    "url": "https://example.com/login",
                    "domain": "example.com",
                    "ip": "93.184.216.34",
                    "asn": "AS15133",
                    "country": "US",
                    "status": "200",
                    "title": "Example",
                    "server": "ECS",
                },
                "stats": {"requests": 12, "uniqIPs": 2},
                "verdicts": {"overall": {"malicious": False, "score": 0}},
                "result": "https://urlscan.io/result/scan-id/",
                "screenshot": "https://urlscan.io/screenshots/scan-id.png",
            }
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(urlscan_api_key="urlscan-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await URLScanProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["found"] is True
    assert result.summary["result_count"] == 1
    assert result.summary["results"][0]["scan_id"] == "scan-id"
    assert result.summary["results"][0]["domain"] == "example.com"
    assert result.summary["results"][0]["requests"] == 12
    assert result.summary["results"][0]["malicious"] is False
    assert context.http.calls[0][0] == "https://urlscan.io/api/v1/search/"
    assert context.http.calls[0][1]["params"] == {"q": "domain:example.com", "size": "10"}
    assert context.http.calls[0][1]["headers"]["API-Key"] == "urlscan-key"


@pytest.mark.asyncio
async def test_urlscan_url_query_escapes_quotes():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"total": 0, "results": []})),
        config=Config(urlscan_api_key="urlscan-key"),
    )
    indicator = Indicator(
        value='https://example.com/"quoted"',
        type="url",
        normalized='https://example.com/"quoted"',
    )

    result = await URLScanProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["found"] is False
    assert context.http.calls[0][1]["params"]["q"] == (
        'page.url:"https://example.com/\\"quoted\\"" OR task.url:"https://example.com/\\"quoted\\""'
    )


@pytest.mark.asyncio
async def test_urlscan_rate_limit():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"message": "too many requests"}, status_code=429)),
        config=Config(urlscan_api_key="urlscan-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await URLScanProvider().enrich(indicator, context)

    assert result.status == RATE_LIMITED
    assert result.error == "too many requests"


@pytest.mark.asyncio
async def test_virustotal_ip_summary():
    data = {
        "data": {
            "id": "8.8.8.8",
            "type": "ip_address",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 80,
                    "malicious": 1,
                    "suspicious": 2,
                    "undetected": 10,
                    "timeout": 0,
                },
                "reputation": -3,
                "total_votes": {"harmless": 10, "malicious": 2},
                "tags": ["public-dns"],
                "last_analysis_date": 1700000000,
                "last_modification_date": 1700000100,
                "asn": 15169,
                "as_owner": "Google LLC",
                "network": "8.8.8.0/24",
                "regional_internet_registry": "ARIN",
                "continent": "NA",
                "country": "US",
                "jarm": "jarm-hash",
                "whois_date": 1700000200,
            },
        }
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(virustotal_api_key="vt-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await VirusTotalProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["vt_type"] == "ip_address"
    assert result.summary["detection_ratio"] == "3/93"
    assert result.summary["asn"] == 15169
    assert result.summary["as_owner"] == "Google LLC"
    assert result.summary["country"] == "US"
    assert result.summary["whois_date"] == "2023-11-14T22:16:40+00:00"
    assert context.http.calls[0][0] == "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
    assert context.http.calls[0][1]["headers"]["x-apikey"] == "vt-key"


@pytest.mark.asyncio
async def test_virustotal_domain_summary():
    data = {
        "data": {
            "id": "example.com",
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 70,
                    "malicious": 0,
                    "suspicious": 1,
                    "undetected": 8,
                    "timeout": 0,
                },
                "reputation": 12,
                "total_votes": {"harmless": 5, "malicious": 0},
                "categories": {
                    "BitDefender": "business",
                    "Forcepoint ThreatSeeker": "information technology",
                },
                "creation_date": 808372800,
                "last_dns_records_date": 1700000000,
                "last_https_certificate_date": 1700000100,
                "whois_date": 1700000200,
                "registrar": "RESERVED-Internet Assigned Numbers Authority",
                "jarm": "domain-jarm",
                "popularity_ranks": {
                    "Alexa": {"rank": 123, "timestamp": 1700000300},
                },
                "last_dns_records": [
                    {"type": "A", "ttl": 300, "value": "93.184.216.34"},
                    {"type": "MX", "ttl": 300, "priority": 10, "value": "mail.example.com"},
                ],
                "favicon": {"raw_md5": "favicon-md5"},
            },
        }
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(virustotal_api_key="vt-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await VirusTotalProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["detection_ratio"] == "1/79"
    assert result.summary["registrar"] == "RESERVED-Internet Assigned Numbers Authority"
    assert result.summary["categories"]["BitDefender"] == "business"
    assert result.summary["creation_date"] == "1995-08-14T04:00:00+00:00"
    assert result.summary["popularity_ranks"][0]["source"] == "Alexa"
    assert result.summary["last_dns_records"][1]["priority"] == 10


@pytest.mark.asyncio
async def test_virustotal_file_hash_summary():
    data = {
        "data": {
            "id": "sha256-value",
            "type": "file",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 40,
                    "malicious": 9,
                    "suspicious": 1,
                    "undetected": 20,
                    "timeout": 0,
                },
                "reputation": -20,
                "total_votes": {"harmless": 1, "malicious": 8},
                "tags": ["peexe", "signed"],
                "meaningful_name": "invoice.exe",
                "names": [f"name-{index}.exe" for index in range(12)],
                "type_description": "Win32 EXE",
                "type_tag": "peexe",
                "magic": "PE32 executable",
                "size": 123456,
                "md5": "md5-value",
                "sha1": "sha1-value",
                "sha256": "sha256-value",
                "ssdeep": "ssdeep-value",
                "tlsh": "tlsh-value",
                "vhash": "vhash-value",
                "authentihash": "authentihash-value",
                "pe_info": {"imphash": "imphash-value"},
                "creation_date": 1600000000,
                "first_submission_date": 1600000100,
                "last_submission_date": 1700000000,
                "times_submitted": 22,
                "unique_sources": 4,
                "downloadable": True,
                "capabilities_tags": ["spawns-processes"],
                "popular_threat_classification": {
                    "popular_threat_name": [{"value": "emotet"}, {"value": "loader"}],
                },
                "sandbox_verdicts": {
                    "Zenbox": {
                        "category": "malicious",
                        "malware_classification": ["trojan"],
                        "malware_names": ["emotet"],
                    }
                },
                "crowdsourced_ids_stats": {"high": 2, "medium": 1},
                "packers": {"PEiD": "UPX"},
                "signature_info": {"product": "Example"},
                "trid": [{"file_type": "Win32 EXE", "probability": 90.0}] * 6,
            },
        }
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(virustotal_api_key="vt-key"),
    )
    indicator = Indicator(value="sha256-value", type="sha256", normalized="sha256-value")

    result = await VirusTotalProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["detection_ratio"] == "10/70"
    assert result.summary["meaningful_name"] == "invoice.exe"
    assert len(result.summary["names"]) == 10
    assert result.summary["imphash"] == "imphash-value"
    assert result.summary["threat_names"] == ["emotet", "loader"]
    assert result.summary["sandbox_verdicts"][0]["sandbox"] == "Zenbox"
    assert len(result.summary["trid"]) == 5


@pytest.mark.asyncio
async def test_virustotal_error_statuses():
    auth_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": {"message": "bad key"}}, status_code=401)),
        config=Config(virustotal_api_key="vt-key"),
    )
    rate_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": {"message": "rate limited"}}, status_code=429)),
        config=Config(virustotal_api_key="vt-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    auth_result = await VirusTotalProvider().enrich(indicator, auth_context)
    rate_result = await VirusTotalProvider().enrich(indicator, rate_context)

    assert auth_result.status == AUTH_ERROR
    assert auth_result.error == "bad key"
    assert rate_result.status == RATE_LIMITED
    assert rate_result.error == "rate limited"


@pytest.mark.asyncio
async def test_malwarebazaar_hash_lookup_summary():
    data = {
        "query_status": "ok",
        "data": [
            {
                "sha256_hash": "sha256-value",
                "sha1_hash": "sha1-value",
                "md5_hash": "md5-value",
                "file_name": "loader.exe",
                "file_type": "exe",
                "file_type_mime": "application/x-dosexec",
                "file_size": 12345,
                "signature": "Emotet",
                "first_seen": "2025-01-01 00:00:00",
                "last_seen": "2025-01-02 00:00:00",
                "reporter": "abuse_ch",
                "anonymous": 0,
                "tags": ["exe", "emotet"],
                "origin_country": "US",
                "delivery_method": "email_attachment",
                "intelligence": {"downloads": "10", "uploads": "2", "mail": "1"},
                "clamav": "Win.Trojan.Emotet",
                "vendor_intel": {
                    "ANY.RUN": {
                        "verdict": "malicious",
                        "malware_family": "emotet",
                        "signatures": [
                            {"signature": f"sig-{index}", "score": index} for index in range(12)
                        ],
                    },
                    "ReversingLabs": "known",
                },
                "yara_rules": [
                    {
                        "rule_name": "emotet_rule",
                        "author": "analyst",
                        "description": "matches emotet",
                        "reference": "https://example.com",
                    }
                ],
                "comments": [
                    {
                        "date_added": "2025-01-03 00:00:00",
                        "display_name": "analyst",
                        "comment": "seen in campaign",
                    }
                ],
                "code_sign": [{"subject_cn": "Example"}],
                "imphash": "imphash-value",
                "tlsh": "tlsh-value",
                "telfhash": "telfhash-value",
                "ssdeep": "ssdeep-value",
                "dhash_icon": "icon-hash",
            }
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(value="sha256-value", type="sha256", normalized="sha256-value")

    result = await MalwareBazaarProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["found"] is True
    assert result.summary["signature"] == "Emotet"
    assert result.summary["file_name"] == "loader.exe"
    assert result.summary["intelligence"]["downloads"] == "10"
    assert result.summary["vendor_intel"]["ANY.RUN"]["verdict"] == "malicious"
    assert len(result.summary["vendor_intel"]["ANY.RUN"]["signatures"]) == 10
    assert result.summary["yara_rules"][0]["rule_name"] == "emotet_rule"
    assert result.summary["comments"][0]["comment"] == "seen in campaign"
    assert context.http.calls[0][0] == "https://mb-api.abuse.ch/api/v1/"
    assert context.http.calls[0][1]["data"] == {"query": "get_info", "hash": "sha256-value"}
    assert context.http.calls[0][1]["headers"]["Auth-Key"] == "abusech-key"


@pytest.mark.asyncio
async def test_malwarebazaar_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(abusech_api_key=None)
    )
    indicator = Indicator(value="sha256-value", type="sha256", normalized="sha256-value")

    result = await MalwareBazaarProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_malwarebazaar_hash_not_found_is_success():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"query_status": "hash_not_found"})),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(value="sha256-value", type="sha256", normalized="sha256-value")

    result = await MalwareBazaarProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary == {"found": False, "query_status": "hash_not_found"}
    assert context.http.calls[0][1]["headers"]["Auth-Key"] == "abusech-key"


@pytest.mark.asyncio
async def test_malwarebazaar_api_error_returns_failed_result():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"query_status": "illegal_hash"})),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(value="bad", type="sha256", normalized="bad")

    result = await MalwareBazaarProvider().enrich(indicator, context)

    assert result.status == FAILED
    assert result.error == "illegal_hash"


@pytest.mark.asyncio
async def test_urlhaus_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(abusech_api_key=None)
    )
    indicator = Indicator(
        value="http://example.com/payload.exe",
        type="url",
        normalized="http://example.com/payload.exe",
    )

    result = await URLhausProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_urlhaus_url_lookup_summary():
    data = {
        "query_status": "ok",
        "id": "105821",
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/105821/",
        "url": "http://example.com/payload.exe",
        "url_status": "online",
        "host": "example.com",
        "date_added": "2026-01-01 00:00:00 UTC",
        "last_online": None,
        "threat": "malware_download",
        "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"},
        "reporter": "abuse_ch",
        "larted": "true",
        "takedown_time_seconds": None,
        "tags": ["exe", "loader"],
        "payloads": [
            {
                "firstseen": "2026-01-01",
                "filename": "payload.exe",
                "file_type": "exe",
                "response_size": "12345",
                "response_md5": "md5-value",
                "response_sha256": "sha256-value",
                "signature": "Loader",
                "virustotal": {"result": "10 / 70", "percent": "14.29"},
                "imphash": "imphash-value",
                "ssdeep": "ssdeep-value",
                "tlsh": "tlsh-value",
                "magika": "pebin",
                "urlhaus_download": "https://urlhaus-api.abuse.ch/v1/download/sha256-value/",
            }
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(
        value="http://example.com/payload.exe",
        type="url",
        normalized="http://example.com/payload.exe",
    )

    result = await URLhausProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["found"] is True
    assert result.summary["url_status"] == "online"
    assert result.summary["blacklists"]["surbl"] == "listed"
    assert result.summary["payload_count"] == 1
    assert result.summary["payloads"][0]["sha256"] == "sha256-value"
    assert context.http.calls[0][0] == "https://urlhaus-api.abuse.ch/v1/url/"
    assert context.http.calls[0][1]["data"] == {"url": "http://example.com/payload.exe"}
    assert context.http.calls[0][1]["headers"]["Auth-Key"] == "abusech-key"


@pytest.mark.asyncio
async def test_urlhaus_host_lookup_summary():
    data = {
        "query_status": "ok",
        "urlhaus_reference": "https://urlhaus.abuse.ch/host/example.com/",
        "host": "example.com",
        "firstseen": "2026-01-01 00:00:00 UTC",
        "url_count": "2",
        "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"},
        "urls": [
            {
                "id": "1",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
                "url": "http://example.com/a.exe",
                "url_status": "offline",
                "date_added": "2026-01-01 00:00:00 UTC",
                "threat": "malware_download",
                "reporter": "abuse_ch",
                "tags": ["exe"],
            },
            {
                "id": "2",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/2/",
                "url": "http://example.com/b.exe",
                "url_status": "online",
                "date_added": "2026-01-02 00:00:00 UTC",
                "threat": "malware_download",
                "reporter": "abuse_ch",
                "tags": ["loader"],
            },
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await URLhausProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["host"] == "example.com"
    assert result.summary["url_count"] == "2"
    assert result.summary["urls_shown"] == 2
    assert result.summary["urls"][1]["status"] == "online"
    assert context.http.calls[0][0] == "https://urlhaus-api.abuse.ch/v1/host/"
    assert context.http.calls[0][1]["data"] == {"host": "example.com"}


@pytest.mark.asyncio
async def test_urlhaus_payload_lookup_summary():
    data = {
        "query_status": "ok",
        "md5_hash": "md5-value",
        "sha256_hash": "sha256-value",
        "file_type": "exe",
        "file_size": "241664",
        "signature": "Heodo",
        "firstseen": "2026-01-01 00:00:00",
        "lastseen": "2026-01-02 00:00:00",
        "url_count": "1",
        "urlhaus_download": "https://urlhaus-api.abuse.ch/v1/download/sha256-value/",
        "virustotal": {"result": "17 / 69", "percent": "24.64"},
        "imphash": "imphash-value",
        "ssdeep": "ssdeep-value",
        "tlsh": "tlsh-value",
        "magika": "pebin",
        "urls": [
            {
                "url_id": "105243",
                "url": "http://example.com/payload.exe",
                "url_status": "offline",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/105243/",
                "filename": "payload.exe",
                "firstseen": "2026-01-01",
                "lastseen": None,
            }
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(value="sha256-value", type="sha256", normalized="sha256-value")

    result = await URLhausProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["signature"] == "Heodo"
    assert result.summary["virustotal"]["result"] == "17 / 69"
    assert result.summary["urls"][0]["url_id"] == "105243"
    assert context.http.calls[0][0] == "https://urlhaus-api.abuse.ch/v1/payload/"
    assert context.http.calls[0][1]["data"] == {"sha256_hash": "sha256-value"}


@pytest.mark.asyncio
async def test_urlhaus_no_results_is_success():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"query_status": "no_results"})),
        config=Config(abusech_api_key="abusech-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await URLhausProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary == {"found": False, "query_status": "no_results"}


@pytest.mark.asyncio
async def test_pulsedive_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(pulsedive_api_key=None)
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await PulsediveProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_pulsedive_indicator_summary():
    data = {
        "iid": 123,
        "indicator": "example.com",
        "type": "domain",
        "risk": "high",
        "risk_recommended": "medium",
        "riskfactors": [{"risk": "high", "description": "listed by feed"}],
        "manualrisk": 0,
        "retired": 0,
        "stamp_added": "2026-01-01 00:00:00",
        "stamp_updated": "2026-01-02 00:00:00",
        "stamp_seen": "2026-01-03 00:00:00",
        "summary": {"properties": 4, "threats": 1},
        "attributes": {"port": ["80", "443"], "technology": ["nginx"]},
        "threats": [
            {"tid": 9, "threat": "Mirai", "category": "malware", "risk": "high", "retired": 0}
        ],
        "feeds": [{"fid": 7, "feed": "Example Feed", "category": "malware", "risk": "high"}],
        "properties": {
            "dns": [{"name": "A", "value": "192.0.2.10", "latest": 1, "stamp_seen": "2026-01-03"}],
            "http": {"name": "title", "value": "Index"},
        },
        "redirects": ["http://example.net/"],
        "ports": [{"port": 80, "protocol": "tcp"}],
        "technologies": ["nginx"],
        "country": "United States",
        "countrycode": "US",
        "region": "California",
        "city": "San Francisco",
        "latitude": 37.77,
        "longitude": -122.41,
        "asn": "AS64500",
        "organization": "Example Org",
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(pulsedive_api_key="pulsedive-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await PulsediveProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["iid"] == 123
    assert result.summary["risk"] == "high"
    assert result.summary["risk_factors"][0]["description"] == "listed by feed"
    assert result.summary["attributes"][0] == {"category": "port", "value": "80"}
    assert result.summary["threats"][0]["name"] == "Mirai"
    assert result.summary["feeds"][0]["name"] == "Example Feed"
    assert result.summary["properties"][0]["group"] == "dns"
    assert result.summary["geo"]["country_code"] == "US"
    assert context.http.calls[0][0] == "https://pulsedive.com/api/indicator.php"
    assert context.http.calls[0][1]["params"]["indicator"] == "example.com"
    assert context.http.calls[0][1]["params"]["key"] == "pulsedive-key"


@pytest.mark.asyncio
async def test_pulsedive_error_and_rate_statuses():
    auth_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": "bad key"}, status_code=403)),
        config=Config(pulsedive_api_key="pulsedive-key"),
    )
    rate_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": "rate limit"}, status_code=429)),
        config=Config(pulsedive_api_key="pulsedive-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    auth_result = await PulsediveProvider().enrich(indicator, auth_context)
    rate_result = await PulsediveProvider().enrich(indicator, rate_context)

    assert auth_result.status == AUTH_ERROR
    assert auth_result.error == "bad key"
    assert rate_result.status == RATE_LIMITED
    assert rate_result.error == "rate limit"


@pytest.mark.asyncio
async def test_shodan_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(shodan_api_key=None)
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await ShodanProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_shodan_ip_summary():
    data = {
        "ip_str": "8.8.8.8",
        "asn": "AS15169",
        "org": "Google LLC",
        "isp": "Google",
        "os": None,
        "country_name": "United States",
        "country_code": "US",
        "region_code": "CA",
        "city": "Mountain View",
        "latitude": 37.386,
        "longitude": -122.0838,
        "hostnames": ["dns.google"],
        "domains": ["google.com"],
        "ports": [53, 443],
        "tags": ["dns"],
        "vulns": {"CVE-2024-0001": {"cvss": 7.5, "verified": True, "summary": "example vuln"}},
        "last_update": "2026-01-01T00:00:00",
        "data": [
            {
                "port": 443,
                "transport": "tcp",
                "product": "nginx",
                "version": "1.25",
                "_shodan": {"module": "https"},
                "timestamp": "2026-01-01T00:00:00",
                "hostnames": ["dns.google"],
                "domains": ["google.com"],
                "ssl": {
                    "cipher": {"name": "TLS_AES_128_GCM_SHA256"},
                    "cert": {
                        "subject": {"CN": "dns.google"},
                        "issuer": {"CN": "Google Trust Services"},
                        "expired": False,
                        "fingerprint": {"sha256": "fingerprint"},
                    },
                },
                "http": {
                    "title": "Google DNS",
                    "server": "nginx",
                    "host": "dns.google",
                    "status": 200,
                    "html_hash": 123,
                },
                "vulns": {"CVE-2024-0002": {"cvss": 5.0, "verified": False}},
            }
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(shodan_api_key="shodan-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await ShodanProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["ip"] == "8.8.8.8"
    assert result.summary["asn"] == "AS15169"
    assert result.summary["ports"] == [53, 443]
    assert result.summary["vulns"][0]["cve"] == "CVE-2024-0001"
    assert result.summary["services"][0]["ssl"]["subject_cn"] == "dns.google"
    assert result.summary["services"][0]["http"]["title"] == "Google DNS"
    assert context.http.calls[0][0] == "https://api.shodan.io/shodan/host/8.8.8.8"
    assert context.http.calls[0][1]["params"]["key"] == "shodan-key"


@pytest.mark.asyncio
async def test_shodan_domain_summary():
    data = {
        "domain": "shodan.io",
        "tags": ["spf", "dmarc"],
        "subdomains": ["www", "api", "account"],
        "more": False,
        "data": [
            {
                "subdomain": "",
                "type": "MX",
                "value": "aspmx.l.google.com",
                "last_seen": "2026-01-01T00:00:00",
            },
            {
                "subdomain": "api",
                "type": "A",
                "value": "104.18.12.238",
                "last_seen": "2026-01-02T00:00:00",
            },
        ],
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(shodan_api_key="shodan-key"),
    )
    indicator = Indicator(value="shodan.io", type="domain", normalized="shodan.io")

    result = await ShodanProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["domain"] == "shodan.io"
    assert result.summary["subdomain_count"] == 3
    assert result.summary["record_count"] == 2
    assert result.summary["records_shown"] == 2
    assert result.summary["records"][1]["subdomain"] == "api"
    assert context.http.calls[0][0] == "https://api.shodan.io/dns/domain/shodan.io"


@pytest.mark.asyncio
async def test_shodan_not_found_and_error_statuses():
    not_found_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": "No information available"}, status_code=404)),
        config=Config(shodan_api_key="shodan-key"),
    )
    auth_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": "Invalid API key"}, status_code=401)),
        config=Config(shodan_api_key="shodan-key"),
    )
    rate_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"error": "rate limit"}, status_code=429)),
        config=Config(shodan_api_key="shodan-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    not_found = await ShodanProvider().enrich(indicator, not_found_context)
    auth = await ShodanProvider().enrich(indicator, auth_context)
    rate = await ShodanProvider().enrich(indicator, rate_context)

    assert not_found.status == SUCCESS
    assert not_found.summary["found"] is False
    assert auth.status == AUTH_ERROR
    assert auth.error == "Invalid API key"
    assert rate.status == RATE_LIMITED
    assert rate.error == "rate limit"


@pytest.mark.asyncio
async def test_viewdns_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(viewdns_api_key=None)
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await ViewDNSProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_greynoise_missing_key_contract():
    context = RuntimeContext(
        cache=DummyCache(), http=DummyHTTP(), config=Config(greynoise_api_key=None)
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await GreyNoiseProvider().enrich(indicator, context)

    assert isinstance(result, ProviderResult)
    assert result.status == AUTH_ERROR


@pytest.mark.asyncio
async def test_ipapi_success_includes_richer_summary():
    data = {
        "status": "success",
        "query": "8.8.8.8",
        "continent": "North America",
        "country": "United States",
        "countryCode": "US",
        "regionName": "Virginia",
        "city": "Ashburn",
        "zip": "20149",
        "timezone": "America/New_York",
        "isp": "Google LLC",
        "org": "Google Public DNS",
        "as": "AS15169 Google LLC",
        "asname": "GOOGLE",
        "mobile": False,
        "proxy": False,
        "hosting": True,
    }
    context = RuntimeContext(cache=DummyCache(), http=FakeHTTP(FakeResponse(data)), config=Config())
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await IPAPIProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["ip"] == "8.8.8.8"
    assert result.summary["country_code"] == "US"
    assert result.summary["as_name"] == "GOOGLE"
    assert result.summary["hosting"] is True
    assert "fields" in context.http.calls[0][1]["params"]


@pytest.mark.asyncio
async def test_ipapi_failure_body_returns_failed_result():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"status": "fail", "message": "private range"})),
        config=Config(),
    )
    indicator = Indicator(value="10.0.0.1", type="ip", normalized="10.0.0.1")

    result = await IPAPIProvider().enrich(indicator, context)

    assert result.status == FAILED
    assert result.error == "private range"


@pytest.mark.asyncio
async def test_rdap_domain_success_includes_events_nameservers_and_entities():
    data = {
        "handle": "2336799_DOMAIN_COM-VRSN",
        "ldhName": "EXAMPLE.COM",
        "status": ["active"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"},
        ],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Reserved Registrar"]]],
            },
            {
                "roles": ["administrative"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Admin"]]],
            },
        ],
        "notices": [{"title": "Terms of Service"}],
    }
    context = RuntimeContext(cache=DummyCache(), http=FakeHTTP(FakeResponse(data)), config=Config())
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await RDAPProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["registrar"] == "Reserved Registrar"
    assert result.summary["created"] == "1995-08-14T04:00:00Z"
    assert result.summary["nameservers"] == ["A.IANA-SERVERS.NET", "B.IANA-SERVERS.NET"]
    assert result.summary["entities"][1]["name"] == "Example Admin"
    assert result.summary["notices"] == ["Terms of Service"]


@pytest.mark.asyncio
async def test_rdap_ip_success_includes_network_fields():
    data = {
        "handle": "NET-8-8-8-0-2",
        "name": "GOGL",
        "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255",
        "ipVersion": "v4",
        "parentHandle": "NET-8-0-0-0-0",
    }
    context = RuntimeContext(cache=DummyCache(), http=FakeHTTP(FakeResponse(data)), config=Config())
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await RDAPProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["start_address"] == "8.8.8.0"
    assert result.summary["end_address"] == "8.8.8.255"
    assert result.summary["ip_version"] == "v4"


@pytest.mark.asyncio
async def test_viewdns_domain_dns_records():
    data = {
        "response": {
            "records": [
                {"name": "example.com", "type": "A", "ttl": "300", "data": "93.184.216.34"},
                {
                    "name": "example.com",
                    "type": "MX",
                    "ttl": "300",
                    "priority": "10",
                    "data": "mail.example.com",
                },
            ]
        }
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(viewdns_api_key="viewdns-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await ViewDNSProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["record_count"] == 2
    assert result.summary["records_shown"] == 2
    assert result.summary["records"][0]["type"] == "A"
    assert context.http.calls[0][0] == "https://api.viewdns.info/dnsrecord/"
    assert context.http.calls[0][1]["params"]["recordtype"] == "ANY"


@pytest.mark.asyncio
async def test_viewdns_ip_reverse_records():
    reverse_dns = {"response": {"rdns": "dns.google"}}
    reverse_ip = {
        "response": {
            "domain_count": "2",
            "domains": [
                {"name": "one.example", "last_resolved": "2025-01-01"},
                {"name": "two.example", "last_resolved": "2025-01-02"},
            ],
        }
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=SequenceHTTP([FakeResponse(reverse_dns), FakeResponse(reverse_ip)]),
        config=Config(viewdns_api_key="viewdns-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await ViewDNSProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["reverse_dns"] == "dns.google"
    assert result.summary["reverse_ip_domain_count"] == "2"
    assert result.summary["reverse_ip_domains_shown"] == 2
    assert result.summary["reverse_ip_domains"][1]["name"] == "two.example"
    assert {call[0] for call in context.http.calls} == {
        "https://api.viewdns.info/reversedns/",
        "https://api.viewdns.info/reverseip/",
    }


@pytest.mark.asyncio
async def test_viewdns_api_error_returns_failed_result():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"response": {"error": "invalid api key"}})),
        config=Config(viewdns_api_key="viewdns-key"),
    )
    indicator = Indicator(value="example.com", type="domain", normalized="example.com")

    result = await ViewDNSProvider().enrich(indicator, context)

    assert result.status == FAILED
    assert result.error == "invalid api key"


@pytest.mark.asyncio
async def test_viewdns_reverse_ip_summary_is_capped():
    reverse_dns = {"response": {"rdns": "dns.google"}}
    reverse_ip = {
        "response": {
            "domain_count": "60",
            "domains": [
                {"name": f"domain-{index}.example", "last_resolved": "2026-01-01"}
                for index in range(60)
            ],
        }
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=SequenceHTTP([FakeResponse(reverse_dns), FakeResponse(reverse_ip)]),
        config=Config(viewdns_api_key="viewdns-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    result = await ViewDNSProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["reverse_ip_domain_count"] == "60"
    assert result.summary["reverse_ip_domains_shown"] == 50
    assert len(result.summary["reverse_ip_domains"]) == 50


@pytest.mark.asyncio
async def test_greynoise_full_ip_context_summary():
    data = {
        "ip": "64.39.104.22",
        "business_service_intelligence": {
            "found": True,
            "category": "vulnerability_management",
            "name": "Qualys",
            "explanation": "Known vulnerability management scanner.",
            "trust_level": "1",
        },
        "internet_scanner_intelligence": {
            "first_seen": "2025-05-25",
            "last_seen": "2025-05-25",
            "found": True,
            "tags": [
                {
                    "name": "Qualys",
                    "category": "actor",
                    "intention": "benign",
                    "recommend_block": False,
                    "cves": [],
                    "references": ["https://www.qualys.com/"],
                }
            ],
            "actor": "Qualys",
            "spoofable": True,
            "classification": "benign",
            "cves": ["CVE-2024-0001"],
            "bot": False,
            "vpn": False,
            "vpn_service": "",
            "tor": False,
            "metadata": {
                "asn": "AS27385",
                "source_country": "United States",
                "source_country_code": "US",
                "source_city": "San Jose",
                "domain": "qualys.com",
                "rdns": "scanner.qualys.com",
                "rdns_parent": "qualys.com",
                "rdns_validated": True,
                "organization": "QUALYS, Inc.",
                "category": "business",
                "os": "Linux",
                "sensor_count": 1,
                "sensor_hits": 2,
                "region": "California",
                "latitude": 37.3394,
                "longitude": -121.895,
                "mobile": False,
                "single_destination": True,
                "destination_countries": ["Spain"],
                "destination_asns": ["AS174"],
                "carrier": "",
                "datacenter": "",
            },
            "raw_data": {
                "scan": [
                    {"port": 443, "protocol": "TCP", "application": "HTTPS"},
                    {"port": 22, "protocol": "TCP"},
                ],
                "ja3": ["ja3-fingerprint"],
                "hassh": ["hassh-fingerprint"],
                "http": {
                    "md5": ["body-md5"],
                    "cookie_keys": ["session"],
                    "request_authorization": ["Bearer"],
                    "request_cookies": ["id=1"],
                    "request_header": ["Host: example.com"],
                    "method": ["GET", "POST"],
                    "path": ["/", "/login"],
                    "request_origin": ["https://example.com"],
                    "useragent": ["scanner-agent"],
                },
                "source": {"bytes": 144},
                "tls": {
                    "cipher": ["TLS_AES_128_GCM_SHA256"],
                    "ja4": ["ja4-fingerprint"],
                },
                "ssh": {
                    "key": ["ssh-rsa AAAA"],
                },
            },
            "last_seen_timestamp": "2025-05-25 04:28:29",
        },
        "request_metadata": {"restricted_fields": ["raw_data"], "message": ""},
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(greynoise_api_key="greynoise-key"),
    )
    indicator = Indicator(value="64.39.104.22", type="ip", normalized="64.39.104.22")

    result = await GreyNoiseProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["found"] is True
    assert result.summary["noise"] is True
    assert result.summary["riot"] is True
    assert result.summary["classification"] == "benign"
    assert result.summary["actor"] == "Qualys"
    assert result.summary["business_category"] == "vulnerability_management"
    assert result.summary["asn"] == "AS27385"
    assert result.summary["rdns_validated"] is True
    assert result.summary["source_latitude"] == 37.3394
    assert result.summary["source_longitude"] == -121.895
    assert result.summary["scan"][0]["port"] == 443
    assert result.summary["scan"][0]["application"] == "HTTPS"
    assert result.summary["ja3"] == ["ja3-fingerprint"]
    assert result.summary["hassh"] == ["hassh-fingerprint"]
    assert result.summary["http_methods"] == ["GET", "POST"]
    assert result.summary["http_paths"] == ["/", "/login"]
    assert result.summary["http_user_agents"] == ["scanner-agent"]
    assert result.summary["http_request_headers"] == ["Host: example.com"]
    assert result.summary["http_cookie_keys"] == ["session"]
    assert result.summary["http_body_md5"] == ["body-md5"]
    assert result.summary["tls_ciphers"] == ["TLS_AES_128_GCM_SHA256"]
    assert result.summary["tls_ja4"] == ["ja4-fingerprint"]
    assert result.summary["ssh_keys"] == ["ssh-rsa AAAA"]
    assert result.summary["source_bytes"] == 144
    assert result.summary["tags"][0]["name"] == "Qualys"
    assert result.summary["restricted_fields"] == ["raw_data"]
    assert context.http.calls[0][0] == "https://api.greynoise.io/v3/ip/64.39.104.22"
    assert context.http.calls[0][1]["headers"]["key"] == "greynoise-key"


@pytest.mark.asyncio
async def test_greynoise_community_style_summary():
    data = {
        "ip": "1.1.1.1",
        "noise": False,
        "riot": True,
        "classification": "benign",
        "name": "Cloudflare",
        "link": "https://viz.greynoise.io/riot/1.1.1.1",
        "last_seen": "2020-01-01",
        "message": "Success",
    }
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse(data)),
        config=Config(greynoise_api_key="greynoise-key"),
    )
    indicator = Indicator(value="1.1.1.1", type="ip", normalized="1.1.1.1")

    result = await GreyNoiseProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["riot"] is True
    assert result.summary["noise"] is False
    assert result.summary["actor"] == "Cloudflare"
    assert result.summary["link"] == "https://viz.greynoise.io/riot/1.1.1.1"


@pytest.mark.asyncio
async def test_greynoise_not_found_is_successful_context():
    context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(
            FakeResponse({"message": "IP not observed scanning the internet."}, status_code=404)
        ),
        config=Config(greynoise_api_key="greynoise-key"),
    )
    indicator = Indicator(value="203.0.113.10", type="ip", normalized="203.0.113.10")

    result = await GreyNoiseProvider().enrich(indicator, context)

    assert result.status == SUCCESS
    assert result.summary["found"] is False
    assert result.summary["message"] == "IP not observed scanning the internet."


@pytest.mark.asyncio
async def test_greynoise_auth_and_rate_limit_statuses():
    auth_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"message": "Authentication Error"}, status_code=401)),
        config=Config(greynoise_api_key="greynoise-key"),
    )
    rate_context = RuntimeContext(
        cache=DummyCache(),
        http=FakeHTTP(FakeResponse({"message": "rate limit exceeded"}, status_code=429)),
        config=Config(greynoise_api_key="greynoise-key"),
    )
    indicator = Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8")

    auth_result = await GreyNoiseProvider().enrich(indicator, auth_context)
    rate_result = await GreyNoiseProvider().enrich(indicator, rate_context)

    assert auth_result.status == AUTH_ERROR
    assert rate_result.status == RATE_LIMITED
