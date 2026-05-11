from __future__ import annotations

import asyncio
from typing import Annotated

import httpx
import typer
from rich.console import Console

from radar.cache.sqlite import SQLiteCache
from radar.config import Config, RuntimeContext
from radar.core.classify import classify
from radar.core.normalize import normalize_value
from radar.engine import EnrichmentEngine
from radar.providers.registry import build_providers
from radar.renderers.console import render_console
from radar.renderers.json import render_json

app = typer.Typer(
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    help="Passive intelligence enrichment CLI.",
)


@app.command()
def enrich(
    indicator: Annotated[str, typer.Argument(help="IP, domain, URL, or file hash to enrich.")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Render structured JSON output.")
    ] = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Disable provider cache.")] = False,
    provider: Annotated[
        list[str] | None,
        typer.Option("--provider", help="Limit execution to one or more provider names."),
    ] = None,
    raw: Annotated[
        bool, typer.Option("--raw", help="Include raw provider responses with --json.")
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show runtime details.")] = False,
) -> None:
    asyncio.run(
        _run(
            indicator=indicator,
            json_output=json_output,
            no_cache=no_cache,
            provider=provider,
            raw=raw,
            verbose=verbose,
        )
    )


async def _run(
    indicator: str,
    json_output: bool,
    no_cache: bool,
    provider: list[str] | None,
    raw: bool,
    verbose: bool,
) -> None:
    console = Console()

    try:
        normalized = normalize_value(indicator)
        parsed = classify(indicator)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    config = Config.from_env()
    cache = SQLiteCache(config.cache_path)

    async with httpx.AsyncClient(timeout=10, follow_redirects=True) as http:
        context = RuntimeContext(cache=cache, http=http, config=config, verbose=verbose)
        if normalized != indicator:
            context.log("warning", f"Refanged input: {indicator} -> {normalized}")

        try:
            providers = build_providers(config, provider)
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from exc
        if not config.abusech_api_key:
            context.log("warning", "MalwareBazaar and URLhaus disabled: missing API key")
        if not config.greynoise_api_key:
            context.log("warning", "GreyNoise disabled: missing API key")
        if not config.pulsedive_api_key:
            context.log("warning", "Pulsedive disabled: missing API key")
        if not config.shodan_api_key:
            context.log("warning", "Shodan disabled: missing API key")
        if not config.urlscan_api_key:
            context.log("warning", "urlscan disabled: missing API key")
        if not config.virustotal_api_key:
            context.log("warning", "VirusTotal disabled: missing API key")
        if not config.viewdns_api_key:
            context.log("warning", "ViewDNS disabled: missing API key")

        engine = EnrichmentEngine(providers=providers, context=context, use_cache=not no_cache)
        result = await engine.enrich(parsed)

    if json_output:
        console.print(render_json(result, include_raw=raw))
    else:
        render_console(result, console=console, verbose_events=context.events if verbose else None)


def main() -> None:
    app()
