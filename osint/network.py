"""Network intelligence: DNS, WHOIS/RDAP, IP geolocation, subdomains (crt.sh), and TLS/SSL."""
from __future__ import annotations

import ipaddress
import socket
import ssl as _ssl
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.resolver
import dns.reversename
import requests
from ipwhois import IPWhois

from utils.output import (
    print_error,
    print_info,
    print_kv,
    print_section,
    print_table,
    print_warning,
    status_spinner,
)
from utils.session import session

DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def dns_lookup(args: list[str]) -> dict[str, Any] | None:
    """Query common DNS records, reverse PTR (for IPs), and DMARC."""
    if not args:
        print_warning("Usage: dns <domain-or-ip>")
        return None
    target = args[0].strip()

    if _is_ip(target):
        print_section(f"Reverse DNS (PTR): {target}")
        try:
            rev_name = dns.reversename.from_address(target)
            with status_spinner(f"Resolving PTR for {target}..."):
                answers = dns.resolver.resolve(rev_name, "PTR", lifetime=8)
            ptrs = [r.to_text().rstrip(".") for r in answers]
            for ptr in ptrs:
                print_kv("PTR", ptr)
            data = {"target": target, "type": "PTR", "records": ptrs}
            session.record("network", "dns", target, data, f"{len(ptrs)} PTR record(s)")
            return data
        except Exception as exc:
            print_warning(f"No PTR record found ({exc.__class__.__name__}).")
            return None

    print_section(f"DNS Records: {target}")
    records: dict[str, list[str]] = {}
    rows: list[tuple[str, str]] = []

    with status_spinner(f"Querying DNS records for {target}..."):
        for rtype in DNS_TYPES:
            try:
                answers = dns.resolver.resolve(target, rtype, raise_on_no_answer=False, lifetime=8)
                vals = [rdata.to_text().strip('"') for rdata in answers]
                if vals:
                    records[rtype] = vals
                    for v in vals:
                        rows.append((rtype, v))
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NXDOMAIN:
                print_error(f"{target} does not exist (NXDOMAIN).")
                return None
            except dns.exception.Timeout:
                print_warning(f"{rtype} lookup timed out.")
            except Exception as exc:
                print_warning(f"{rtype} lookup failed: {exc}")

        # Check DMARC record
        try:
            dmarc_answers = dns.resolver.resolve(
                f"_dmarc.{target}", "TXT", raise_on_no_answer=False, lifetime=6
            )
            dmarc_vals = [r.to_text().strip('"') for r in dmarc_answers]
            if dmarc_vals:
                records["DMARC"] = dmarc_vals
                for v in dmarc_vals:
                    rows.append(("DMARC", v))
        except Exception:
            pass

    if not rows:
        print_warning("No DNS records found.")
        return None

    print_table(rows, headers=("Type", "Value"), max_col_width=78)
    spf_present = any("v=spf1" in v.lower() for v in records.get("TXT", []))
    dmarc_present = "DMARC" in records
    print_kv("SPF Policy", spf_present)
    print_kv("DMARC Policy", dmarc_present)

    data = {
        "domain": target,
        "records": records,
        "spf": spf_present,
        "dmarc": dmarc_present,
    }
    session.record("network", "dns", target, data, f"{len(rows)} DNS record(s)")
    return data


# Backward-compatible alias (avoid shadowing dns.resolver inside module functions)
dns_cmd = dns_lookup


def _flatten_rdap(data: dict) -> dict:
    """Extract top-level RDAP fields, dates, entities, and nameservers."""
    out: dict[str, Any] = {
        "handle": data.get("handle"),
        "name": data.get("ldhName") or data.get("unicodeName"),
        "status": (
            ", ".join(data.get("status", []))
            if isinstance(data.get("status"), list)
            else data.get("status")
        ),
        "entities": [],
        "nameservers": [],
    }
    event_map = {
        "registration": "registrationDate",
        "expiration": "expirationDate",
        "last changed": "lastChangedDate",
        "last update": "lastChangedDate",
    }
    for ev in data.get("events", []):
        action = (ev.get("eventAction") or "").lower()
        key = event_map.get(action)
        if key:
            out[key] = ev.get("eventDate")

    for ent in data.get("entities", []):
        roles = ",".join(ent.get("roles") or [])
        vcard = ent.get("vcardArray") or []
        fn = None
        if isinstance(vcard, list) and len(vcard) > 1:
            for field in vcard[1]:
                if isinstance(field, list) and field and field[0] == "fn":
                    fn = str(field[3])
                    break
        if fn:
            out["entities"].append(f"{fn} ({roles})" if roles else fn)

    for ns in data.get("nameservers", []):
        out["nameservers"].append(ns.get("ldhName") or ns.get("unicodeName") or "?")
    return out


def whois(args: list[str]) -> dict[str, Any] | None:
    if not args:
        print_warning("Usage: whois <domain-or-ip>")
        return None
    target = args[0].strip()
    is_ip = _is_ip(target)
    print_section(f"WHOIS / RDAP: {target}")

    try:
        with status_spinner(f"Querying RDAP for {target}..."):
            if is_ip:
                obj = IPWhois(target)
                res = obj.lookup_rdap(depth=1)
            else:
                r = requests.get(f"https://rdap.org/domain/{target}", timeout=15)
                r.raise_for_status()
                res = _flatten_rdap(r.json())
    except requests.HTTPError as exc:
        print_error(f"RDAP lookup failed: {exc}")
        return None
    except Exception as exc:
        print_error(f"WHOIS failed: {exc}")
        return None

    if not is_ip:
        for k in ("handle", "name", "status", "registrationDate", "expirationDate", "lastChangedDate"):
            print_kv(k, res.get(k))
        if res.get("entities"):
            print_kv("Entities", res["entities"])
        if res.get("nameservers"):
            print_kv("Nameservers", res["nameservers"])
        session.record("network", "whois", target, res, f"Domain RDAP ({res.get('name') or target})")
        return res

    net = res.get("network") or {}
    summary_data = {
        "ip": target,
        "asn": res.get("asn"),
        "asn_cidr": res.get("asn_cidr"),
        "asn_country_code": res.get("asn_country_code"),
        "asn_description": res.get("asn_description"),
        "asn_registry": res.get("asn_registry"),
        "network_name": net.get("name"),
        "network_cidr": net.get("cidr"),
        "network_range": f"{net.get('start_address', '?')} - {net.get('end_address', '?')}",
        "network_country": net.get("country"),
    }
    for label, val in (
        ("ASN", summary_data["asn"]),
        ("ASN CIDR", summary_data["asn_cidr"]),
        ("ASN Country", summary_data["asn_country_code"]),
        ("ASN Description", summary_data["asn_description"]),
        ("Registry", summary_data["asn_registry"]),
        ("Network Name", summary_data["network_name"]),
        ("Network CIDR", summary_data["network_cidr"]),
        ("IP Range", summary_data["network_range"]),
        ("Net Country", summary_data["network_country"]),
    ):
        print_kv(label, val)

    session.record(
        "network",
        "whois",
        target,
        summary_data,
        f"ASN {summary_data.get('asn')} ({summary_data.get('asn_description')})",
    )
    return summary_data


def geo(args: list[str]) -> dict[str, Any] | None:
    """IP geolocation + ASN/proxy/hosting telemetry via ip-api.com (no key)."""
    if not args:
        print_warning("Usage: geo <ip-or-domain>")
        return None
    target = args[0].strip()
    if not _is_ip(target):
        try:
            target_ip = socket.gethostbyname(target)
            print_info(f"Resolved {target} -> {target_ip}")
        except OSError as exc:
            print_error(f"Could not resolve {target}: {exc}")
            return None
    else:
        target_ip = target

    print_section(f"Geolocation: {target_ip}")
    fields = (
        "status,message,country,countryCode,regionName,city,zip,lat,lon,"
        "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
    )
    try:
        with status_spinner(f"Fetching geolocation for {target_ip}..."):
            r = requests.get(
                f"http://ip-api.com/json/{target_ip}",
                params={"fields": fields},
                timeout=15,
            )
            r.raise_for_status()
            data = r.json()
    except Exception as exc:
        print_error(f"Geo lookup failed: {exc}")
        return None

    if data.get("status") == "fail":
        print_error(data.get("message", "lookup failed"))
        return None

    for label, key in (
        ("Query IP", "query"),
        ("Country", "country"),
        ("Region", "regionName"),
        ("City", "city"),
        ("ZIP", "zip"),
        ("Coordinates", None),
        ("Timezone", "timezone"),
        ("ISP", "isp"),
        ("Org", "org"),
        ("AS", "as"),
        ("Reverse DNS", "reverse"),
        ("Proxy / VPN", "proxy"),
        ("Hosting / DC", "hosting"),
        ("Mobile", "mobile"),
    ):
        if key is None:
            lat, lon = data.get("lat"), data.get("lon")
            if lat is not None and lon is not None:
                print_kv("Coordinates", f"{lat}, {lon}")
                print_kv("Map", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=12/{lat}/{lon}")
        elif key in data and data[key] not in (None, ""):
            print_kv(label, data[key])

    session.record(
        "network",
        "geo",
        target_ip,
        data,
        f"{data.get('city', '?')}, {data.get('country', '?')} ({data.get('isp', '?')})",
    )
    return data


def subdomains(args: list[str]) -> list[str] | None:
    """Discover subdomains via Certificate Transparency logs (crt.sh, no key)."""
    if not args:
        print_warning("Usage: subdomains <domain>")
        return None
    domain = args[0].strip().lower().lstrip("*.")
    print_section(f"Subdomains (crt.sh): {domain}")
    try:
        with status_spinner(f"Querying Certificate Transparency logs for {domain}..."):
            r = requests.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                headers={"User-Agent": "C0rps3-OSINT/2.0"},
                timeout=25,
            )
            r.raise_for_status()
            entries = r.json()
    except ValueError:
        print_error("crt.sh returned non-JSON (rate-limited or busy). Try again shortly.")
        return None
    except requests.RequestException as exc:
        print_error(f"crt.sh request failed: {exc}")
        return None

    found: set[str] = set()
    for entry in entries:
        raw_names = entry.get("name_value", "")
        for name in str(raw_names).splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean and (clean == domain or clean.endswith(f".{domain}")):
                found.add(clean)

    sorted_subs = sorted(found)
    if not sorted_subs:
        print_warning("No subdomains found in crt.sh logs.")
        return []

    print_kv("Unique hosts", len(sorted_subs))
    rows = [(idx, sub) for idx, sub in enumerate(sorted_subs[:60], 1)]
    print_table(rows, headers=("#", "Subdomain"), max_col_width=70)
    if len(sorted_subs) > 60:
        print_info(f"Showing first 60 of {len(sorted_subs)} discovered hosts (all saved in session).")

    session.record(
        "network",
        "subdomains",
        domain,
        {"domain": domain, "count": len(sorted_subs), "subdomains": sorted_subs},
        f"{len(sorted_subs)} unique host(s)",
    )
    return sorted_subs


def ssl_inspect(args: list[str]) -> dict[str, Any] | None:
    """Inspect live TLS/SSL certificate, SANs, issuer, and expiry."""
    if not args:
        print_warning("Usage: ssl <domain[:port]>")
        return None
    raw = args[0].strip()
    if ":" in raw and not raw.startswith("["):
        host, port_s = raw.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            print_error(f"Invalid port: {port_s}")
            return None
    else:
        host, port = raw, 443

    print_section(f"TLS/SSL Certificate: {host}:{port}")
    ctx = _ssl.create_default_context()
    try:
        with status_spinner(f"Connecting via TLS to {host}:{port}..."):
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    proto = ssock.version()
                    cipher = ssock.cipher()
    except Exception as exc:
        print_error(f"TLS inspection failed: {exc}")
        return None

    subject = dict(x[0] for x in cert.get("subject", ()) if x)
    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")

    days_left: int | None = None
    if not_after:
        try:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            pass

    print_kv("Common Name", subject.get("commonName"))
    print_kv("Issuer Org", issuer.get("organizationName") or issuer.get("commonName"))
    print_kv("TLS Version", proto)
    print_kv("Cipher", f"{cipher[0]} ({cipher[2]}-bit)" if cipher else None)
    print_kv("Valid From", not_before)
    print_kv("Valid Until", f"{not_after} ({days_left} days left)" if days_left is not None else not_after)
    print_kv("SAN Count", len(sans))
    if sans:
        print_table([(s,) for s in sans[:25]], headers=("Subject Alt Names",), max_col_width=70)

    data = {
        "host": host,
        "port": port,
        "subject": subject,
        "issuer": issuer,
        "protocol": proto,
        "cipher": cipher[0] if cipher else None,
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days_left,
        "sans": sans,
    }
    session.record(
        "network",
        "ssl",
        f"{host}:{port}",
        data,
        f"CN={subject.get('commonName')}, expires in {days_left}d",
    )
    return data


def run(args: list[str]) -> None:
    """Dispatch: dns <dom> | whois <tgt> | geo <ip> | subdomains <dom> | ssl <dom>"""
    if not args:
        print_warning("Usage: dns <dom> | whois <tgt> | geo <ip> | subdomains <dom> | ssl <dom>")
        return
    cmd, rest = args[0].lower(), args[1:]
    if cmd == "dns":
        dns_lookup(rest)
    elif cmd == "whois":
        whois(rest)
    elif cmd == "geo":
        geo(rest)
    elif cmd in ("subdomains", "subs"):
        subdomains(rest)
    elif cmd in ("ssl", "tls"):
        ssl_inspect(rest)
    else:
        print_warning(f"Unknown network command: {cmd}")
