import json

from rich.console import Console

from radar.core.models import AggregatedResult, Indicator, ProviderResult
from radar.renderers.console import render_console
from radar.renderers.json import render_json


def test_json_renderer_outputs_structured_json():
    result = AggregatedResult(
        indicator=Indicator(value="evil.com", type="domain", normalized="evil.com"),
        results=[
            ProviderResult(
                provider="rdap",
                indicator="evil.com",
                status="success",
                summary={"ok": True},
                raw={"large": True},
            )
        ],
    )

    rendered = json.loads(render_json(result))

    assert rendered["indicator"]["normalized"] == "evil.com"
    assert rendered["results"][0]["provider"] == "rdap"
    assert "raw" not in rendered["results"][0]


def test_json_renderer_can_include_raw_provider_data():
    result = AggregatedResult(
        indicator=Indicator(value="evil.com", type="domain", normalized="evil.com"),
        results=[
            ProviderResult(
                provider="rdap",
                indicator="evil.com",
                status="success",
                summary={},
                raw={"ok": True},
            )
        ],
    )

    rendered = json.loads(render_json(result, include_raw=True))

    assert rendered["results"][0]["raw"] == {"ok": True}


def test_console_renderer_shows_full_provider_data_by_default():
    console = Console(record=True, width=100)
    result = AggregatedResult(
        indicator=Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8"),
        results=[
            ProviderResult(
                provider="viewdns",
                indicator="8.8.8.8",
                status="success",
                summary={
                    "reverse_dns": "dns.google",
                    "reverse_ip_domains": [
                        {"name": f"example-{index}.com", "last_resolved": "2026-05-11"}
                        for index in range(10)
                    ],
                },
            )
        ],
    )

    render_console(result, console=console)
    output = console.export_text()

    assert "Provider Summary" in output
    assert "example-7.com" in output
    assert "example-8.com" in output
    assert "example-9.com" in output
    assert "more hidden" not in output


def test_console_renderer_uses_verbose_for_runtime_events_only():
    console = Console(record=True, width=100)
    result = AggregatedResult(
        indicator=Indicator(value="8.8.8.8", type="ip", normalized="8.8.8.8"),
        results=[
            ProviderResult(
                provider="viewdns",
                indicator="8.8.8.8",
                status="success",
                summary={
                    "reverse_ip_domains": [
                        {"name": f"example-{index}.com", "last_resolved": "2026-05-11"}
                        for index in range(10)
                    ],
                },
            )
        ],
    )

    render_console(result, console=console, verbose_events=[("info", "done")])
    output = console.export_text()

    assert "example-9.com" in output
    assert "more hidden" not in output
    assert "[info] done" in output
