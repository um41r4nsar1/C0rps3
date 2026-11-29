"""Shodan host, search, account info, and free InternetDB lookups."""
from __future__ import annotations

from typing import Any

import requests
import shodan

from . import config
from utils.output import (
    need,
    print_error,
    print_kv,
    print_section,
    print_table,
    print_warning,
    status_spinner,
)
from utils.session import session


def _client():
    key = need(config.get_shodan_key(), "SHODAN_API_KEY")
    if not key:
        return None
    try:
        return shodan.Shodan(key)
    except shodan.APIError as exc:
        print_error(f"Shodan init failed: {exc}")
        return None


def _print_host(host_data: dict) -> None:
    print_section("Shodan Host Report")
    print_kv("IP", host_data.get("ip_str", "?"))
    print_kv("Hostnames", host_data.get("hostnames") or [])
    print_kv("Org", host_data.get("org", "?"))
    print_kv("ISP", host_data.get("isp", "?"))
    print_kv("OS", host_data.get("os", "?"))
    print_kv("Country", host_data.get("country_name", "?"))
    print_kv("City", host_data.get("city", "?"))
    print_kv("ASN", host_data.get("asn", "?"))
    print_kv("Tags", host_data.get("tags") or [])
    print_kv("Last update", host_data.get("last_update", "?"))
    ports = host_data.get("ports", [])
    vulns = host_data.get("vulns") or {}
    if ports:
        print_kv("Open ports", ", ".join(str(p) for p in sorted(ports)))
    if vulns:
        vuln_list = sorted(vulns.keys()) if isinstance(vulns, dict) else sorted(vulns)
        print_kv("Vulns (CVEs)", ", ".join(vuln_list))
    services = []
    for item in host_data.get("data", []):
        services.append((
            item.get("port", "?"),
            item.get("transport", "?"),
            (item.get("product") or "")[:30],
            (item.get("version") or "")[:20],
        ))
    if services:
        print_section(f"Banners ({len(services)})")
        print_table(services, headers=("Port", "Transport", "Product", "Version"))


def host(args: list[str]) -> dict[str, Any] | None:
    if len(args) < 1:
        print_warning("Usage: shodan host <ip>")
        return None
    client = _client()
    if not client:
        return None
    ip = args[0].strip()
    try:
        with status_spinner(f"Querying Shodan host {ip}..."):
            result = client.host(ip)
    except shodan.APIError as exc:
        print_error(f"Shodan error: {exc}")
        return None
    _print_host(result)
    session.record(
        "shodan",
        "shodan host",
        ip,
        {
            "ip": result.get("ip_str"),
            "org": result.get("org"),
            "ports": result.get("ports", []),
            "vulns": list((result.get("vulns") or {}).keys()) if isinstance(result.get("vulns"), dict) else result.get("vulns"),
        },
        f"{len(result.get('ports', []))} open port(s)",
    )
    return result


def search(args: list[str]) -> dict[str, Any] | None:
    if not args:
        print_warning("Usage: shodan search <query>")
        print_warning('Example: shodan search "apache country:US"')
        return None
    client = _client()
    if not client:
        return None
    query = " ".join(args)
    try:
        with status_spinner(f"Searching Shodan for '{query}'..."):
            results = client.search(query)
    except shodan.APIError as exc:
        print_error(f"Shodan error: {exc}")
        return None
    matches = results.get("matches", [])
    print_section(f"Shodan Search: {query}")
    print_kv("Total", results.get("total", "?"))
    if not matches:
        print_warning("No matches.")
        return results
    rows = []
    for m in matches[:25]:
        rows.append((
            m.get("ip_str", "?"),
            m.get("port", "?"),
            (m.get("org") or "?")[:30],
            (m.get("product") or "")[:20],
            m.get("location", {}).get("country_name", "?"),
        ))
    print_table(rows, headers=("IP", "Port", "Org", "Product", "Country"))
    session.record(
        "shodan",
        "shodan search",
        query,
        {"total": results.get("total"), "shown": len(rows)},
        f"{results.get('total', 0)} match(es)",
    )
    return results


def internetdb(args: list[str]) -> dict[str, Any] | None:
    """Free Shodan InternetDB lookup for an IP (no API key required)."""
    if not args:
        print_warning("Usage: shodan internetdb <ip>")
        return None
    ip = args[0].strip()
    print_section(f"Shodan InternetDB (Free): {ip}")
    try:
        with status_spinner(f"Querying InternetDB for {ip}..."):
            r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
        if r.status_code == 404:
            print_warning("No InternetDB information recorded for this IP.")
            return None
        r.raise_for_status()
        data = r.json()
    except requests.RequestException as exc:
        print_error(f"InternetDB request failed: {exc}")
        return None

    ports = sorted(data.get("ports") or [])
    hostnames = data.get("hostnames") or []
    tags = data.get("tags") or []
    cpes = data.get("cpes") or []
    vulns = sorted(data.get("vulns") or [])

    print_kv("IP", data.get("ip", ip))
    print_kv("Open Ports", ", ".join(str(p) for p in ports) if ports else "(none)")
    print_kv("Hostnames", hostnames)
    print_kv("Tags", tags)
    print_kv("CPEs", cpes)
    print_kv("CVEs / Vulns", vulns)

    session.record(
        "shodan",
        "shodan internetdb",
        ip,
        data,
        f"{len(ports)} port(s), {len(vulns)} CVE(s)",
    )
    return data


def info(_args: list[str]) -> None:
    """Show Shodan API plan & remaining credits."""
    client = _client()
    if not client:
        return
    try:
        with status_spinner("Fetching Shodan API info..."):
            res = client.info()
    except shodan.APIError as exc:
        print_error(f"Shodan error: {exc}")
        return
    print_section("Shodan API Account Info")
    print_kv("Plan", res.get("plan"))
    print_kv("Query Credits", res.get("query_credits"))
    print_kv("Scan Credits", res.get("scan_credits"))
    print_kv("Monitored IPs", res.get("monitored_ips"))


def run(args: list[str]) -> None:
    """Dispatch shodan subcommands: host | search | internetdb | info"""
    if not args or args[0] in ("help", "?"):
        print_section("Shodan Commands")
        print_table(
            [
                ("shodan host <ip>", "Full Shodan host report (requires SHODAN_API_KEY)"),
                ("shodan search <query>", "Shodan search query (requires SHODAN_API_KEY)"),
                ("shodan internetdb <ip>", "Free ports, CPEs, tags & CVEs (NO key needed)"),
                ("shodan info", "Show API plan and remaining query/scan credits"),
            ],
            headers=("Subcommand", "Description"),
            max_col_width=64,
        )
        return
    sub = args[0].lower()
    rest = args[1:]
    if sub == "host":
        host(rest)
    elif sub == "search":
        search(rest)
    elif sub in ("internetdb", "idb", "free"):
        internetdb(rest)
    elif sub == "info":
        info(rest)
    else:
        print_warning(f"Unknown shodan subcommand: {sub}")
        print_warning("Try: shodan host <ip> | shodan search <query> | shodan internetdb <ip> | shodan info")
