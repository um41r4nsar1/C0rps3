"""C0rps3 — The Intelligence Tool

Interactive OSINT REPL with Rich terminal GUI, prompt_toolkit autocompletion,
session tracking, and dossier export. Also supports one-shot CLI commands.

Run interactive REPL:
    python main.py

Run one-shot command:
    python main.py dns example.com
    python main.py deep auto 8.8.8.8
"""
from __future__ import annotations

import html
import os
import shlex
import sys
from typing import Callable

# Force UTF-8 on Windows consoles so Unicode banner & Rich box drawing render cleanly.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except Exception:
    pass

from rich.markup import escape

from osint import config
from utils.output import (
    console,
    print_error,
    print_info,
    print_kv,
    print_panel,
    print_section,
    print_success,
    print_table,
    print_warning,
)
from utils.session import session
from utils.tui import create_prompt_session, render_dashboard, render_help

VERSION = "2.0.0"


def _build_commands() -> dict[str, Callable[[list[str]], None]]:
    """Build the command dispatch table lazily."""
    from osint import deep, email_enum, media, network, people, shodan_recon, social, web

    return {
        "help":       _help,
        "?":          _help,
        "exit":       _exit,
        "quit":       _exit,
        "q":          _exit,
        "clear":      _clear,
        "cls":        _clear,
        "about":      _about,
        "keys":       _keys,
        "target":     _target,
        "session":    _session_cmd,
        "export":     _export,
        "shodan":     shodan_recon.run,
        "dns":        lambda a: network.run(["dns"] + a),
        "whois":      lambda a: network.run(["whois"] + a),
        "geo":        _geo_dispatch,
        "subdomains": lambda a: network.run(["subdomains"] + a),
        "ssl":        lambda a: network.run(["ssl"] + a),
        "user":       lambda a: people.run(["user"] + a),
        "email":      lambda a: people.run(["email"] + a),
        "emailenum":  email_enum.run,
        "phone":      lambda a: people.run(["phone"] + a),
        "exif":       lambda a: media.run(["exif"] + a),
        "hash":       lambda a: media.run(["hash"] + a),
        "headers":    lambda a: web.run(["headers"] + a),
        "scrape":     lambda a: web.run(["scrape"] + a),
        "tech":       lambda a: web.run(["tech"] + a),
        "wayback":    lambda a: web.run(["wayback"] + a),
        "paste":      lambda a: web.run(["paste"] + a),
        "github":     lambda a: social.run(["github"] + a),
        "reddit":     lambda a: social.run(["reddit"] + a),
        "twitter":    lambda a: social.run(["twitter"] + a),
        "reverse":    lambda a: social.run(["reverse"] + a),
        "deep":       deep.run,
    }


def _geo_dispatch(args: list[str]) -> None:
    """Support both `geo <ip>` and `geo reverse <lat,lon>`."""
    from osint import network, social

    if args and args[0].lower() == "reverse":
        social.run(["reverse"] + args[1:])
    else:
        network.run(["geo"] + args)


HELP_GROUPS = [
    (
        "Core & Dossier",
        [
            ("help / ?", "Show this categorized help"),
            ("about", "About C0rps3 & runtime info"),
            ("keys [reload]", "Show API key status or reload .env"),
            ("target [val|clear]", "View or set active target"),
            ("session [clear]", "Inspect or reset session findings"),
            ("export <json|md|html>", "Export intelligence dossier report"),
            ("clear / cls", "Clear screen & redraw dashboard"),
            ("exit / quit", "Leave C0rps3"),
        ],
    ),
    (
        "Network & Infrastructure",
        [
            ("dns <dom|ip>", "A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/DMARC/PTR"),
            ("whois <target>", "Domain RDAP or IP WHOIS/ASN"),
            ("geo <ip|dom>", "Geolocation, ASN, proxy/hosting flags"),
            ("subdomains <dom>", "Certificate Transparency logs (crt.sh)"),
            ("ssl <dom[:port]>", "Live TLS cert, SANs, expiry check"),
            ("shodan internetdb <ip>", "Free Shodan ports/CPEs/CVEs (no key)"),
            ("shodan host|search|info", "Full Shodan API lookups (with key)"),
        ],
    ),
    (
        "Identity & Social",
        [
            ("user <u> [--all]", "Concurrent username scan (28 sites)"),
            ("email <addr> [--all]", "DNS, Gravatar, connected accounts, HIBP"),
            ("emailenum <addr> [--all]", "Enumerate connected accounts (13 services)"),
            ("phone <num>", "Parse, carrier, line type, timezones"),
            ("github <u>", "Profile, repos & public commit emails"),
            ("reddit <u>", "Public Reddit karma & profile metadata"),
            ("twitter <handle>", "X/Twitter user lookup (bearer key)"),
        ],
    ),
    (
        "Web, Media & Aggregation",
        [
            ("headers <url>", "HTTP headers + 6-point security audit"),
            ("scrape <url>", "Title, meta, IOCs, emails, robots/sec.txt"),
            ("tech <url>", "CMS, CDN/WAF & framework fingerprint"),
            ("wayback <url|dom>", "Wayback Machine snapshots & CDX URLs"),
            ("paste <query>", "Public paste search (psbdmp.ws)"),
            ("exif <path>", "EXIF metadata + GPS decimal/map decode"),
            ("hash <file|hash>", "Hashes + MalwareBazaar / VT lookup"),
            ("reverse <lat,lon>", "Reverse geocode coords to address"),
            ("deep [type] <tgt>", "Auto or typed full recon pipeline"),
        ],
    ),
]


def _help(_args: list[str]) -> None:
    render_help(HELP_GROUPS)


def _exit(_args: list[str]) -> None:
    console.print("[bold green]Session closed. Stay sharp.[/]")
    sys.exit(0)


def _clear(_args: list[str]) -> None:
    os.system("cls" if os.name == "nt" else "clear")
    render_dashboard(config.get_key_status(), session.stats(), VERSION)


def _about(_args: list[str]) -> None:
    print_section("About C0rps3")
    print_kv("Name", "C0rps3 — The Intelligence Tool")
    print_kv("Version", VERSION)
    print_kv("UI Engine", "Rich + prompt_toolkit")
    print_kv("Session ID", session.session_id)
    print_kv("Findings", len(session.findings))
    print_kv("Config", ".env (see .env.example)")


def _keys(args: list[str]) -> None:
    if args and args[0].lower() == "reload":
        loaded = config.reload_env()
        if loaded:
            print_success("Reloaded .env configuration.")
        else:
            print_warning("No .env file found to reload (using process environment).")

    print_section("API Key Readiness")
    rows = []
    for label, (env_var, configured, scope) in config.get_key_status().items():
        status = "ACTIVE" if configured else "MISSING"
        rows.append((label, env_var, status, scope))
    print_table(rows, headers=("Provider", "Env Variable", "Status", "Capabilities"), max_col_width=52)


def _target(args: list[str]) -> None:
    if not args:
        print_kv("Active Target", session.active_target or "(none)")
        return
    if args[0].lower() == "clear":
        session.set_target(None)
        print_success("Cleared active target.")
        return
    val = " ".join(args).strip()
    session.set_target(val)
    print_success(f"Active target set to: {val}")


def _session_cmd(args: list[str]) -> None:
    if args and args[0].lower() == "clear":
        session.clear()
        print_success(f"Session reset. New session ID: {session.session_id}")
        return

    st = session.stats()
    print_section(f"Investigation Session: {st['session_id']}")
    print_kv("Started (UTC)", st["started_at"])
    print_kv("Active Target", st["active_target"])
    print_kv("Total Findings", st["finding_count"])
    print_kv("Targets Seen", st["targets"])

    if session.findings:
        rows = [
            (idx, f.module, f.command, f.target, f.summary or "-")
            for idx, f in enumerate(session.findings, 1)
        ]
        print_table(rows, headers=("#", "Module", "Command", "Target", "Summary"), max_col_width=50)
    else:
        print_info("No findings recorded yet. Run any recon command to populate the session.")


def _export(args: list[str]) -> None:
    if not args:
        print_warning("Usage: export <json|md|html> [output_path]")
        return
    fmt = args[0].lower()
    out_path = " ".join(args[1:]).strip() or None

    if fmt == "json":
        written = session.export_json(out_path)
    elif fmt in ("md", "markdown"):
        written = session.export_markdown(out_path)
    elif fmt == "html":
        written = session.export_html(out_path)
    else:
        print_warning(f"Unsupported export format '{fmt}'. Choose: json, md, or html.")
        return

    print_panel(
        f"Exported [bold]{len(session.findings)}[/] finding(s) to:\n[bold cyan]{escape(str(written.resolve()))}[/]",
        title="Dossier Exported",
        border_style="green",
    )


def _execute_line(line: str, commands: dict[str, Callable[[list[str]], None]]) -> None:
    line = line.strip()
    if not line:
        return
    try:
        parts = shlex.split(line)
    except ValueError as exc:
        print_error(f"Parse error: {exc}")
        return
    cmd, args = parts[0], parts[1:]
    handler = commands.get(cmd.lower())
    if not handler:
        print_warning(f"Unknown command: {cmd}  (try 'help')")
        return
    try:
        handler(args)
    except KeyboardInterrupt:
        print_warning("Interrupted.")
    except Exception as exc:  # keep the REPL alive on any error
        print_error(f"{exc.__class__.__name__}: {exc}")


def _toolbar_text() -> str:
    st = session.stats()
    key_stat = config.get_key_status()
    ready = sum(1 for _, (_, ok, _) in key_stat.items() if ok)
    tgt = html.escape(st["active_target"] or "none")
    return (
        f" <b>C0rps3 v{VERSION}</b> │ "
        f"Target: <ansicyan>{tgt}</ansicyan> │ "
        f"Findings: <b>{st['finding_count']}</b> │ "
        f"Keys: <b>{ready}/{len(key_stat)}</b> │ "
        f"Tab: complete │ Ctrl+C: cancel "
    )


def repl() -> None:
    render_dashboard(config.get_key_status(), session.stats(), VERSION)
    commands = _build_commands()

    prompt_sess = None
    if sys.stdin.isatty():
        try:
            prompt_sess = create_prompt_session(_toolbar_text)
        except Exception:
            prompt_sess = None

    while True:
        try:
            if prompt_sess is not None:
                from prompt_toolkit.formatted_text import HTML

                tgt = session.active_target
                if tgt:
                    prompt_msg = HTML(
                        f"<prompt.brand>C0rps3</prompt.brand>"
                        f"[<prompt.target>{html.escape(tgt)}</prompt.target>]"
                        f"<prompt.arrow>&gt; </prompt.arrow>"
                    )
                else:
                    prompt_msg = HTML("<prompt.brand>C0rps3</prompt.brand><prompt.arrow>&gt; </prompt.arrow>")
                line = prompt_sess.prompt(prompt_msg)
            else:
                line = input("C0rps3> ")
        except (EOFError, KeyboardInterrupt):
            print()
            _exit([])

        _execute_line(line, commands)


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args:
        if args[0] in ("-h", "--help"):
            _help([])
            return
        if args[0] in ("-v", "--version"):
            print(f"C0rps3 v{VERSION}")
            return
        commands = _build_commands()
        cmd = args[0].lower()
        handler = commands.get(cmd)
        if not handler:
            print_warning(f"Unknown command: {args[0]}  (try '--help')")
            sys.exit(2)
        handler(args[1:])
        return

    repl()


if __name__ == "__main__":
    main()
