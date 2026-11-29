"""Rich-powered terminal GUI helpers + ANSI compatibility layer for C0rps3.

Provides modern terminal UI primitives (styled panels, rounded tables, trees,
rules, spinners, color-coded key-value pairs) while preserving the original
public helper signatures (`print_section`, `print_kv`, `print_table`,
`print_error`, `print_warning`, `print_success`, `need`).
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterable, Mapping, Sequence

try:
    from colorama import init as _colorama_init
    _colorama_init(autoreset=False)
except Exception:
    pass

try:
    from colorama import Fore, Style
except Exception:
    class Fore:  # type: ignore[no-redef]
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = RESET = ""
    class Style:  # type: ignore[no-redef]
        BRIGHT = RESET_ALL = ""

RED = Fore.RED
GREEN = Fore.GREEN
YELLOW = Fore.YELLOW
CYAN = Fore.CYAN
MAGENTA = Fore.MAGENTA
RESET = Style.RESET_ALL
BOLD = Style.BRIGHT

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.theme import Theme
from rich.tree import Tree

C0RPS3_THEME = Theme({
    "brand": "bold red",
    "accent": "bold cyan",
    "muted": "dim white",
    "key": "bold bright_cyan",
    "val": "white",
    "ok": "bold green",
    "warn": "bold yellow",
    "err": "bold red",
    "info": "bright_blue",
    "badge.ok": "black on green",
    "badge.warn": "black on yellow",
    "badge.err": "white on red",
    "badge.info": "black on cyan",
})

console = Console(theme=C0RPS3_THEME, highlight=False, soft_wrap=True)


def set_console(new_console: Console) -> None:
    """Allow tests or callers to swap the active Rich Console."""
    global console
    console = new_console


def print_section(title: str, subtitle: str | None = None) -> None:
    """Print a styled horizontal rule section header."""
    label = f"[accent]{escape(title)}[/]"
    if subtitle:
        label += f" [muted]({escape(subtitle)})[/]"
    console.print()
    console.print(Rule(label, style="cyan", align="left"))


def _format_value(value: Any) -> str:
    """Format common Python types with subtle Rich markup."""
    if value is None or value == "":
        return "[muted]-[/]"
    if isinstance(value, bool):
        return "[ok]Yes[/]" if value else "[muted]No[/]"
    if isinstance(value, (list, tuple)):
        if not value:
            return "[muted](none)[/]"
        return escape(", ".join(str(v) for v in value))
    if isinstance(value, Mapping):
        if not value:
            return "[muted](empty)[/]"
        parts = [f"{k}={v}" for k, v in value.items() if v is not None]
        return escape(", ".join(parts)) if parts else "[muted](empty)[/]"
    return escape(str(value))


def print_kv(label: str, value: Any, label_width: int = 18) -> None:
    """Print a key-value pair with aligned key styling."""
    key_str = escape(str(label)).ljust(label_width)
    val_str = _format_value(value)
    console.print(f"  [key]{key_str}[/] {val_str}")


def print_table(
    rows: Iterable[Sequence[object]],
    headers: Sequence[str],
    title: str | None = None,
    max_col_width: int = 56,
) -> None:
    """Render a rounded Rich table with smart cell truncation."""
    row_list = list(rows)
    if not row_list:
        console.print("  [muted](no results)[/]")
        return

    table = Table(
        title=f"[accent]{escape(title)}[/]" if title else None,
        box=box.ROUNDED,
        border_style="bright_black",
        header_style="bold cyan",
        row_styles=["", "dim"],
        pad_edge=True,
        expand=False,
    )
    for h in headers:
        table.add_column(escape(str(h)), overflow="fold")

    cols = len(headers)
    for row in row_list:
        cells: list[str] = []
        for i in range(cols):
            raw = row[i] if i < len(row) else ""
            s = str(raw) if raw is not None else ""
            if max_col_width and len(s) > max_col_width:
                s = s[: max_col_width - 3] + "..."
            cells.append(_style_status_cell(s))
        table.add_row(*cells)

    console.print(table)


def _style_status_cell(cell: str) -> str:
    """Colorize common status tokens inside table cells."""
    upper = cell.strip().upper()
    escaped = escape(cell)
    if upper in {"FOUND", "VALID", "PASS", "OK", "ACTIVE", "CLEAN"}:
        return f"[ok]{escaped}[/]"
    if upper in {"NOT FOUND", "MISSING", "FAIL", "VULNERABLE", "MALICIOUS", "BREACHED"}:
        return f"[err]{escaped}[/]"
    if upper.startswith("WARN") or upper.startswith("HTTP ") or upper.startswith("ERROR"):
        return f"[warn]{escaped}[/]"
    return escaped


def print_panel(
    body: Any,
    title: str = "",
    border_style: str = "cyan",
    subtitle: str | None = None,
) -> None:
    """Render a bordered Rich Panel."""
    renderable = body if not isinstance(body, str) else Text.from_markup(body)
    console.print(
        Panel(
            renderable,
            title=f"[bold]{escape(title)}[/]" if title else None,
            subtitle=f"[muted]{escape(subtitle)}[/]" if subtitle else None,
            border_style=border_style,
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def print_tree(title: str, branches: Mapping[str, Any]) -> None:
    """Render a hierarchical Rich Tree from a nested mapping/list."""
    tree = Tree(f"[brand]{escape(title)}[/]")

    def _add(node: Tree, items: Any) -> None:
        if isinstance(items, Mapping):
            for k, v in items.items():
                if isinstance(v, (Mapping, list, tuple)):
                    branch = node.add(f"[key]{escape(str(k))}[/]")
                    _add(branch, v)
                else:
                    node.add(f"[key]{escape(str(k))}[/]: {_format_value(v)}")
        elif isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, (Mapping, list, tuple)):
                    _add(node, item)
                else:
                    node.add(_format_value(item))
        else:
            node.add(_format_value(items))

    _add(tree, branches)
    console.print(tree)


def print_error(msg: str) -> None:
    console.print(f"[err][!][/] {escape(str(msg))}")


def print_warning(msg: str) -> None:
    console.print(f"[warn][~][/] {escape(str(msg))}")


def print_success(msg: str) -> None:
    console.print(f"[ok][+][/] {escape(str(msg))}")


def print_info(msg: str) -> None:
    console.print(f"[info][*][/] {escape(str(msg))}")


def need(value: Any, name: str) -> Any:
    """Return value if truthy; otherwise print a 'missing key/setup' hint and return None."""
    if value:
        return value
    print_error(f"Missing {name}. Set it in your .env file (see .env.example) and run 'keys reload'.")
    return None


@contextmanager
def status_spinner(message: str):
    """Show an animated Rich spinner while an operation runs."""
    if console.is_terminal:
        with console.status(f"[accent]{escape(message)}[/]", spinner="dots"):
            yield
    else:
        yield


def make_progress(description: str = "Working") -> Progress:
    """Create a styled Rich Progress bar for concurrent OSINT scans."""
    return Progress(
        SpinnerColumn(style="cyan"),
        TextColumn(f"[accent]{escape(description)}[/]"),
        BarColumn(bar_width=28, complete_style="red", finished_style="green"),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )
