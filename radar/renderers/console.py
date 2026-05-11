from __future__ import annotations

from collections.abc import Iterable

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from radar.core.models import (
    AUTH_ERROR,
    FAILED,
    RATE_LIMITED,
    SKIPPED,
    SUCCESS,
    AggregatedResult,
)

STATUS_STYLES = {
    SUCCESS: "bold green",
    FAILED: "bold red",
    RATE_LIMITED: "bold yellow",
    AUTH_ERROR: "bold red",
    SKIPPED: "dim",
}

PRIMARY_KEYS = (
    "found",
    "risk",
    "risk_recommended",
    "query_status",
    "message",
    "name",
    "handle",
    "country",
    "country_code",
    "asn",
    "org",
    "isp",
    "registrar",
    "reverse_dns",
    "domain",
    "ip",
    "hostnames",
    "ports",
    "tags",
    "record_count",
    "service_count",
    "subdomain_count",
    "reverse_ip_domain_count",
)


def render_console(
    result: AggregatedResult,
    console: Console | None = None,
    verbose_events=None,
) -> None:
    console = console or Console()
    indicator = result.indicator
    console.print(
        Panel(
            Group(
                Text(indicator.normalized, style="bold"),
                Text(f"type: {indicator.type}", style="dim"),
            ),
            title="Indicator",
            expand=False,
        )
    )
    console.print()

    if not result.results:
        console.print("[yellow]No providers selected for this indicator.[/yellow]")
        return

    console.print(_provider_overview(result))
    console.print()

    for provider_result in result.results:
        console.print(_provider_panel(provider_result))

    if verbose_events:
        console.print()
        console.print("[bold]Verbose[/bold]")
        for level, message in verbose_events:
            style = "yellow" if level == "warning" else "dim"
            console.print(Text(f"[{level}] {message}", style=style))


def _provider_overview(result: AggregatedResult) -> Table:
    table = Table(title="Provider Summary", expand=True)
    table.add_column("Provider", style="bold", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Finding")
    table.add_column("Notes")

    for provider_result in result.results:
        table.add_row(
            provider_result.provider,
            _status_text(provider_result.status),
            Text(_finding(provider_result), overflow="fold"),
            Text(_notes(provider_result), style="dim", overflow="fold"),
        )
    return table


def _provider_panel(provider_result) -> Panel:
    title = Text(provider_result.provider, style="bold")
    title.append(" ")
    title.append_text(_status_text(provider_result.status))
    if provider_result.cached:
        title.append(" cached", style="dim")

    renderables = []
    if provider_result.error:
        renderables.append(Text(f"Error: {provider_result.error}", style="red"))

    if provider_result.summary:
        renderables.extend(_summary_renderables(provider_result.summary))

    if not renderables:
        renderables.append(Text("No summary data.", style="dim"))

    return Panel(Group(*renderables), title=title, expand=True)


def _summary_renderables(summary: dict) -> list:
    renderables = []
    fields = list(_ordered_items(summary))

    for key, value in fields:
        if value in (None, "", [], {}):
            continue
        label = _label(key)
        if isinstance(value, list):
            renderable = _list_renderable(label, value)
        elif isinstance(value, dict):
            renderable = _dict_renderable(label, value)
        else:
            renderable = _scalar_renderable(label, value)
        if renderable is not None:
            renderables.append(renderable)
    return renderables


def _ordered_items(summary: dict) -> Iterable[tuple[str, object]]:
    seen = set()
    for key in PRIMARY_KEYS:
        if key in summary:
            seen.add(key)
            yield key, summary[key]
    for key, value in summary.items():
        if key not in seen:
            yield key, value


def _scalar_renderable(label: str, value) -> Text:
    text = Text()
    text.append(f"{label}: ", style="bold")
    text.append(str(value))
    return text


def _list_renderable(label: str, values: list):
    if not values:
        return None

    if _list_of_dicts(values):
        return _dict_list_table(label, values)

    tree = Tree(Text(label, style="bold"))
    for value in values:
        tree.add(Text(_format_value(value), overflow="fold"))
    return tree


def _dict_renderable(label: str, value: dict):
    if not value:
        return None
    tree = Tree(Text(label, style="bold"))
    for nested_key, nested_value in value.items():
        _add_tree_value(tree, _label(str(nested_key)), nested_value)
    return tree


def _dict_list_table(label: str, values: list[dict]) -> Table:
    columns = _table_columns(values)
    table = Table(title=label, expand=True)
    for column in columns:
        table.add_column(_label(column), overflow="fold")
    for item in values:
        table.add_row(*(Text(_format_value(item.get(column, ""))) for column in columns))
    return table


def _table_columns(values: list[dict]) -> list[str]:
    columns = []
    for item in values:
        for key, value in item.items():
            if value in (None, "", [], {}):
                continue
            if key not in columns:
                columns.append(str(key))
    return columns[:6] or ["value"]


def _add_tree_value(tree: Tree, label: str, value) -> None:
    if isinstance(value, dict):
        branch = tree.add(Text(label, style="bold"))
        for nested_key, nested_value in value.items():
            _add_tree_value(branch, _label(str(nested_key)), nested_value)
        return

    if isinstance(value, list):
        branch = tree.add(Text(label, style="bold"))
        for item in value:
            if isinstance(item, dict):
                item_branch = branch.add(Text(_format_value(item), overflow="fold"))
                for nested_key, nested_value in item.items():
                    _add_tree_value(item_branch, _label(str(nested_key)), nested_value)
            else:
                branch.add(Text(_format_value(item), overflow="fold"))
        return

    text = Text()
    text.append(f"{label}: ", style="bold")
    text.append(_format_value(value))
    tree.add(text)


def _finding(provider_result) -> str:
    if provider_result.error:
        return provider_result.error
    summary = provider_result.summary or {}
    parts = []
    for key in ("found", "risk", "risk_recommended", "query_status", "message"):
        if key in summary:
            parts.append(f"{_label(key)}: {_format_value(summary[key])}")
    for key in ("country", "asn", "org", "registrar", "reverse_dns", "name", "handle"):
        if key in summary and len(parts) < 4:
            parts.append(f"{_label(key)}: {_format_value(summary[key])}")
    return " | ".join(parts) if parts else "No summary"


def _notes(provider_result) -> str:
    notes = []
    summary = provider_result.summary or {}
    for key in (
        "record_count",
        "records_shown",
        "service_count",
        "subdomain_count",
        "reverse_ip_domain_count",
        "reverse_ip_domains_shown",
    ):
        if key in summary:
            notes.append(f"{_label(key)}: {summary[key]}")
    if provider_result.cached:
        notes.append("cached")
    return " | ".join(notes)


def _status_text(status: str) -> Text:
    return Text(status, style=STATUS_STYLES.get(status, "white"))


def _list_of_dicts(values: list) -> bool:
    return all(isinstance(value, dict) for value in values)


def _format_value(value) -> str:
    if isinstance(value, dict):
        return ", ".join(
            f"{key.replace('_', ' ').title()}: {_format_value(nested)}"
            for key, nested in value.items()
            if nested not in (None, "", [])
        )
    if isinstance(value, list):
        return ", ".join(_format_value(item) for item in value)
    return str(value)


def _label(key: str) -> str:
    return key.replace("_", " ").title()
