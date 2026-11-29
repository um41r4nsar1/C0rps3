"""Deep OSINT aggregation with automatic target classification."""
from __future__ import annotations

import ipaddress
import re
from typing import List

from rich.markup import escape

from utils.output import print_info, print_panel, print_warning
from utils.session import session


def detect_target_type(target: str) -> str:
    """Heuristically classify a target into ip, url, email, phone, domain, or user."""
    t = target.strip()
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if re.match(r"^https?://", t, re.IGNORECASE):
        return "url"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", t):
        return "email"
    if re.fullmatch(r"\+?[0-9][0-9\-\s().]{6,20}", t):
        return "phone"
    if "." in t and " " not in t and re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", t):
        return "domain"
    return "user"


def _run_ip(target: str) -> None:
    from . import config, network, shodan_recon

    shodan_recon.internetdb([target])
    if config.get_shodan_key():
        shodan_recon.host([target])
    else:
        print_info("Skipping full Shodan host lookup (SHODAN_API_KEY unset; InternetDB completed).")
    network.whois([target])
    network.dns_lookup([target])
    network.geo([target])


def _run_domain(target: str) -> None:
    from . import network, web

    network.whois([target])
    network.dns_lookup([target])
    network.ssl_inspect([target])
    network.subdomains([target])
    web.headers([target])
    web.tech([target])

    try:
        import dns.resolver

        answers = dns.resolver.resolve(target, "A", raise_on_no_answer=False, lifetime=6)
        if answers:
            ip = answers[0].to_text()
            network.geo([ip])
    except Exception:
        pass


def _run_user(username: str) -> None:
    from . import config, people, social

    people.user([username])
    social.github([username])
    social.reddit([username])
    if config.get_twitter_bearer():
        social.twitter([username])


def _run_email(address: str) -> None:
    from . import people

    people.email([address])


def _run_phone(number: str) -> None:
    from . import people

    people.phone([number])


def _run_url(url: str) -> None:
    from . import web

    web.headers([url])
    web.tech([url])
    web.scrape([url])
    web.wayback([url])


def run(args: List[str]) -> None:
    """Dispatch deep OSINT aggregation.

    Usage:
        deep <target>                (auto-detect target type)
        deep auto <target>           (auto-detect target type)
        deep <ip|domain|user|email|phone|url> <target>
    """
    if not args:
        print_warning("Usage: deep <type|auto> <target>  (types: ip, domain, user, email, phone, url)")
        return

    known_types = {"auto", "ip", "domain", "user", "email", "phone", "url"}
    if len(args) == 1 or args[0].lower() not in known_types:
        typ = "auto"
        target = " ".join(args).strip()
    else:
        typ = args[0].lower()
        target = " ".join(args[1:]).strip()

    if not target:
        print_warning("Missing target for deep command.")
        return

    if typ == "auto":
        typ = detect_target_type(target)
        print_info(f"Auto-classified target '{target}' as: {typ}")

    session.set_target(target)
    before = len(session.findings)

    dispatch = {
        "ip": _run_ip,
        "domain": _run_domain,
        "user": _run_user,
        "email": _run_email,
        "phone": _run_phone,
        "url": _run_url,
    }
    fn = dispatch.get(typ)
    if not fn:
        print_warning(f"Unknown deep target type: {typ}. Supported: auto, ip, domain, user, email, phone, url.")
        return

    fn(target)
    added = len(session.findings) - before
    print_panel(
        f"Target: [bold cyan]{escape(target)}[/] ([white]{escape(typ)}[/])\n"
        f"Modules recorded: [bold green]{added}[/]  •  Total session findings: [bold]{len(session.findings)}[/]\n"
        f"Run [cyan]export html[/] or [cyan]export md[/] to save this dossier.",
        title="Deep Recon Complete",
        border_style="green",
    )
