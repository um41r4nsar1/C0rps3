"""Terminal GUI components: dashboard banner, categorized help, and prompt_toolkit REPL."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Sequence, Tuple

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from utils.output import console

ASCII_BANNER = """\
 ██████╗ ██████╗ ██████╗ ██████╗ ███████╗██████╗
██╔════╝██╔═████╗██╔══██╗██╔══██╗██╔════╝╚════██╗
██║     ██║██╔██║██████╔╝██████╔╝███████╗ █████╔╝
██║     ████╔╝██║██╔══██╗██╔═══╝ ╚════██║ ╚═══██╗
╚██████╗╚██████╔╝██║  ██║██║     ███████║██████╔╝
 ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝╚═════╝"""

SKULL_ART = """\
      ⢀⢤⣢⣵⣾⣾⣿⣿⣿⣹⣿⣿⣿⣿⣶⣯⣵⣒⡠⢄
     ⢸⣎⣿⣿⣿⣿⣿⡿⠛⠛⠻⣿⣿⣿⣿⣿⣿⡇⣿⣟⣵⣦
     ⢸⡇⠼⣿⣿⣿⡟⠀⢠⣤⢸⡊⢻⣿⡿⣿⣿⡇⣿⣿⣷⣝⣕
     ⢸⡇⢑⢻⣿⣿⣧⡀⣅⡡⣠⠆⠹⣿⣿⣿⣿⣷⣿⣿⣿⣿⣷
     ⢸⣷⣿⠠⣞⢿⣿⣿⣿⣿⢟⡫⡗⡢⡑⢭⣗⡺⢷⣙⠿⣿⣿
     ⣸⣿⣿⣾⡇⠄⠁⠋⣊⢟⠬⡻⣯⡵⣣⡻⣟⡦⢾⣿⣋⣇⢉
     ⠠⠰⣹⢔⠹⣿⣿⣫⠁⢰⡌⢿⡎⢜⠝⡿⣟⡫⢗⡫⠏⠙⢫
       ⡚⠘⢿⣯⡅ ⢸⠇⠄⠉⠲⠔⡱⡻⢿⣽⣁⠢⢼⣶
       ⢀⠄⠎⢿⣷ ⢸⠇⡄⡆⡌⠁⡂⡘⢠⠱⠨⢛⢿⣶
        ⠈⠈⠒⠊⡻⡇⡄⡒⠤⡀⠁⠃⠁⢠⢀⠁⠂⢉⢊
          ⠘⠠⢬⠐⠱⠺⢵⡣⢆⡅⢆⡎⠘⠈⠘⢰⠰"""


def render_dashboard(
    key_status: Mapping[str, Tuple[str, bool, str]],
    session_stats: Mapping[str, Any],
    version: str = "2.0.0",
) -> None:
    """Render the startup C0rps3 terminal GUI dashboard."""
    banner_text = Text()
    banner_text.append(ASCII_BANNER + "\n", style="bold red")
    banner_text.append(SKULL_ART + "\n", style="red")
    banner_text.append("C0rps3 — The Intelligence Tool", style="bold white")
    banner_text.append(f"  v{version}", style="bold cyan")

    hero_panel = Panel(
        Align.center(banner_text),
        border_style="red",
        box=box.HEAVY,
        padding=(0, 2),
    )

    status_table = Table(box=None, show_header=False, pad_edge=False, expand=True)
    status_table.add_column("Key", style="bold cyan", no_wrap=True)
    status_table.add_column("Val", style="white")

    status_table.add_row("Session", escape(str(session_stats.get("session_id", "-"))))
    status_table.add_row("Active Target", escape(str(session_stats.get("active_target") or "(none)")))
    status_table.add_row("Findings", str(session_stats.get("finding_count", 0)))
    status_table.add_row("", "")

    for label, (_env, configured, scope) in key_status.items():
        badge = "[bold green]● READY[/]" if configured else "[yellow]○ UNSET[/]"
        status_table.add_row(label, f"{badge} [dim]{scope}[/]")

    status_table.add_row("", "")
    status_table.add_row("Quick Start", "[cyan]help[/]  |  [cyan]deep auto <target>[/]  |  [cyan]export html[/]")
    status_table.add_row("Controls", "[dim]Tab: autocomplete  •  ↑/↓: history  •  Ctrl+C: cancel[/]")

    status_panel = Panel(
        status_table,
        title="[bold cyan]Tactical Status & Keys[/]",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(1, 2),
    )

    console.print()
    if console.width >= 108:
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)
        grid.add_row(hero_panel, status_panel)
        console.print(grid)
    else:
        console.print(hero_panel)
        console.print(status_panel)
    console.print()


def render_help(groups: Sequence[Tuple[str, Sequence[Tuple[str, str]]]]) -> None:
    """Render categorized OSINT command tables."""
    console.print()
    panels = []
    for category, rows in groups:
        tbl = Table(box=box.SIMPLE, show_header=False, pad_edge=False, expand=True)
        tbl.add_column("Command", style="bold cyan", no_wrap=True)
        tbl.add_column("Description", style="white")
        for cmd, desc in rows:
            tbl.add_row(escape(cmd), escape(desc))
        panels.append(
            Panel(
                tbl,
                title=f"[bold red]{category}[/]",
                border_style="bright_black",
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )

    if console.width >= 110:
        console.print(Columns(panels, equal=True, expand=True))
    else:
        for p in panels:
            console.print(p)


def create_prompt_session(
    toolbar_provider: Callable[[], str],
    history_path: str | Path = ".c0rps3_history",
):
    """Create a prompt_toolkit PromptSession with completion, history, and toolbar."""
    from prompt_toolkit import PromptSession
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    from prompt_toolkit.completion import NestedCompleter, PathCompleter
    from prompt_toolkit.formatted_text import ANSI, HTML
    from prompt_toolkit.history import FileHistory, InMemoryHistory
    from prompt_toolkit.styles import Style

    path_comp = PathCompleter(expanduser=True)
    completer = NestedCompleter.from_nested_dict({
        "help": None,
        "about": None,
        "clear": None,
        "cls": None,
        "exit": None,
        "quit": None,
        "keys": {"reload": None},
        "target": {"clear": None},
        "session": {"clear": None},
        "export": {"json": None, "md": None, "html": None},
        "shodan": {
            "host": None,
            "search": None,
            "internetdb": None,
            "info": None,
        },
        "dns": None,
        "whois": None,
        "geo": {"reverse": None},
        "subdomains": None,
        "ssl": None,
        "user": None,
        "email": None,
        "emailenum": None,
        "phone": None,
        "github": None,
        "reddit": None,
        "twitter": None,
        "exif": path_comp,
        "hash": path_comp,
        "headers": None,
        "scrape": None,
        "tech": None,
        "wayback": None,
        "paste": None,
        "reverse": None,
        "deep": {
            "auto": None,
            "ip": None,
            "domain": None,
            "user": None,
            "email": None,
            "phone": None,
            "url": None,
        },
    })

    try:
        history = FileHistory(str(history_path))
    except Exception:
        history = InMemoryHistory()

    style = Style.from_dict({
        "prompt.brand": "bold #ff4d5a",
        "prompt.target": "#39d0d8",
        "prompt.arrow": "bold #ffffff",
        "bottom-toolbar": "bg:#11161f #c9d1d9",
        "completion-menu.completion": "bg:#161b22 #c9d1d9",
        "completion-menu.completion.current": "bg:#ff4d5a #ffffff bold",
    })

    def _bottom_toolbar():
        return HTML(toolbar_provider())

    return PromptSession(
        history=history,
        auto_suggest=AutoSuggestFromHistory(),
        completer=completer,
        complete_while_typing=False,
        style=style,
        bottom_toolbar=_bottom_toolbar,
    )
