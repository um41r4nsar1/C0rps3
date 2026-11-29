"""Web reconnaissance: HTTP security headers, page scraping/IOCs, tech fingerprinting, Wayback, paste."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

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

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

SECURITY_HEADERS = (
    ("Strict-Transport-Security", "HSTS"),
    ("Content-Security-Policy", "CSP"),
    ("X-Frame-Options", "Clickjacking Protection"),
    ("X-Content-Type-Options", "MIME Sniffing Protection"),
    ("Referrer-Policy", "Referrer Control"),
    ("Permissions-Policy", "Browser Feature Policy"),
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SOCIAL_DOMAINS = (
    "github.com", "twitter.com", "x.com", "linkedin.com", "instagram.com",
    "facebook.com", "youtube.com", "t.me", "discord.gg", "mastodon.social",
)


def _normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        return f"https://{raw}"
    return raw


def headers(args: list[str]) -> dict[str, Any] | None:
    if not args:
        print_warning("Usage: headers <url>")
        return None
    url = _normalize_url(args[0])
    print_section(f"HTTP Headers & Security Audit: {url}")
    try:
        with status_spinner(f"Fetching headers from {url}..."):
            r = requests.get(url, headers={"User-Agent": UA}, timeout=15, allow_redirects=True)
    except requests.RequestException as exc:
        print_error(f"Request failed: {exc}")
        return None

    print_kv("Final URL", r.url)
    print_kv("Status", f"{r.status_code} {r.reason}")
    print_kv("Encoding", r.encoding)
    print_kv("Content-Type", r.headers.get("Content-Type", "?"))
    print_kv("Server", r.headers.get("Server", "?"))
    print_kv("Cookies", len(r.cookies))

    lower_headers = {k.lower(): v for k, v in r.headers.items()}
    audit_rows: list[tuple[str, str, str]] = []
    present_count = 0
    for hdr, purpose in SECURITY_HEADERS:
        val = lower_headers.get(hdr.lower())
        if val:
            present_count += 1
            audit_rows.append((hdr, "PASS", val[:60]))
        else:
            audit_rows.append((hdr, "MISSING", purpose))

    print_section(f"Security Headers Score: {present_count}/{len(SECURITY_HEADERS)}")
    print_table(audit_rows, headers=("Header", "Status", "Value / Purpose"), max_col_width=56)

    print_section("All Response Headers")
    print_table(
        [(k, v) for k, v in r.headers.items()],
        headers=("Header", "Value"),
        max_col_width=64,
    )

    data = {
        "final_url": r.url,
        "status_code": r.status_code,
        "security_score": f"{present_count}/{len(SECURITY_HEADERS)}",
        "headers": dict(r.headers),
    }
    session.record("web", "headers", url, data, f"HTTP {r.status_code}, security {present_count}/{len(SECURITY_HEADERS)}")
    return data


def scrape(args: list[str]) -> dict[str, Any] | None:
    if not args:
        print_warning("Usage: scrape <url>")
        return None
    url = _normalize_url(args[0])
    print_section(f"Web Scrape & IOC Extraction: {url}")
    try:
        with status_spinner(f"Scraping {url}..."):
            r = requests.get(url, headers={"User-Agent": UA}, timeout=20)
            r.raise_for_status()
    except requests.RequestException as exc:
        print_error(f"Request failed: {exc}")
        return None

    soup = BeautifulSoup(r.text, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else None
    meta_desc = og_desc = generator = None
    for tag in soup.find_all("meta"):
        name = (tag.get("name") or "").lower()
        prop = (tag.get("property") or "").lower()
        content = tag.get("content")
        if name == "description" and content:
            meta_desc = content
        elif prop == "og:description" and content:
            og_desc = content
        elif name == "generator" and content:
            generator = content

    base_host = urlparse(r.url).netloc.lower()
    links: list[tuple[str, str]] = []
    social_links: set[str] = set()
    external_hosts: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith("#") or href.lower().startswith("javascript:"):
            continue
        abs_url = urljoin(r.url, href)
        host = urlparse(abs_url).netloc.lower()
        if host and host != base_host:
            external_hosts.add(host)
        if any(sd in host for sd in SOCIAL_DOMAINS):
            social_links.add(abs_url)
        if len(links) < 25:
            text = a.get_text(" ", strip=True)[:50]
            links.append((abs_url[:70], text))

    emails = sorted(set(EMAIL_RE.findall(r.text)))[:20]
    scripts = [urljoin(r.url, s["src"]) for s in soup.find_all("script", src=True)][:15]
    forms_count = len(soup.find_all("form"))

    print_kv("Title", title or "(none)")
    print_kv("Meta Description", meta_desc)
    print_kv("OG Description", og_desc)
    print_kv("Generator", generator)
    print_kv("Forms Found", forms_count)
    print_kv("Scripts Found", len(soup.find_all("script", src=True)))
    print_kv("External Hosts", sorted(external_hosts)[:12])
    print_kv("Emails Extracted", emails)
    print_kv("Social Links", sorted(social_links)[:12])

    # Quick robots.txt & security.txt probe
    root = f"{urlparse(r.url).scheme}://{urlparse(r.url).netloc}"
    for probe in ("/robots.txt", "/.well-known/security.txt"):
        try:
            pr = requests.get(root + probe, headers={"User-Agent": UA}, timeout=5)
            print_kv(probe, f"HTTP {pr.status_code} ({len(pr.text)} bytes)" if pr.ok else f"HTTP {pr.status_code}")
        except requests.RequestException:
            pass

    if links:
        print_section(f"First {len(links)} Links")
        print_table(links, headers=("URL", "Anchor Text"), max_col_width=56)

    data = {
        "url": r.url,
        "title": title,
        "generator": generator,
        "emails": emails,
        "social_links": sorted(social_links),
        "external_hosts": sorted(external_hosts),
        "scripts_sample": scripts,
        "forms_count": forms_count,
    }
    session.record("web", "scrape", r.url, data, f"{len(emails)} email(s), {len(external_hosts)} external host(s)")
    return data


def tech(args: list[str]) -> dict[str, Any] | None:
    """Fingerprint web server, CDN/WAF, CMS, and frontend frameworks."""
    if not args:
        print_warning("Usage: tech <url>")
        return None
    url = _normalize_url(args[0])
    print_section(f"Technology Fingerprinting: {url}")
    try:
        with status_spinner(f"Fingerprinting {url}..."):
            r = requests.get(url, headers={"User-Agent": UA}, timeout=15, allow_redirects=True)
    except requests.RequestException as exc:
        print_error(f"Request failed: {exc}")
        return None

    hdrs = {k.lower(): v for k, v in r.headers.items()}
    html = r.text
    html_low = html.lower()
    cookies = {c.name.lower() for c in r.cookies}

    detected: list[tuple[str, str, str]] = []

    def _add(cat: str, name: str, evidence: str) -> None:
        detected.append((cat, name, evidence))

    server = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    if server:
        _add("Web Server", server, "Server header")
    if powered:
        _add("Runtime / Stack", powered, "X-Powered-By header")

    if "cf-ray" in hdrs or "cloudflare" in server.lower():
        _add("CDN / WAF", "Cloudflare", "cf-ray / Server header")
    if "x-amz-cf-id" in hdrs or "cloudfront" in hdrs.get("via", "").lower():
        _add("CDN", "Amazon CloudFront", "x-amz-cf-id / Via header")
    if "x-served-by" in hdrs and "fastly" in str(hdrs):
        _add("CDN", "Fastly", "Fastly headers")
    if "x-vercel-id" in hdrs:
        _add("Hosting", "Vercel", "x-vercel-id header")
    if "x-nf-request-id" in hdrs:
        _add("Hosting", "Netlify", "x-nf-request-id header")

    if "wp-content" in html_low or "wp-includes" in html_low:
        _add("CMS", "WordPress", "wp-content/wp-includes in HTML")
    if "__next_data__" in html_low or "/_next/static" in html_low:
        _add("Framework", "Next.js", "__NEXT_DATA__ / _next/static")
    if "data-reactroot" in html_low or "react" in html_low and "react-dom" in html_low:
        _add("Frontend", "React", "React bundle markers")
    if "ng-version" in html_low:
        _add("Frontend", "Angular", "ng-version attribute")
    if "cdn.shopify.com" in html_low or "shopify" in cookies:
        _add("E-Commerce", "Shopify", "cdn.shopify.com / cookies")
    if "csrftoken" in cookies:
        _add("Framework", "Django (probable)", "csrftoken cookie")
    if "laravel_session" in cookies:
        _add("Framework", "Laravel", "laravel_session cookie")
    if "phpsessid" in cookies:
        _add("Language", "PHP", "PHPSESSID cookie")
    if "jsessionid" in cookies:
        _add("Language", "Java", "JSESSIONID cookie")

    soup = BeautifulSoup(html, "html.parser")
    gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if gen and gen.get("content"):
        _add("Generator", gen["content"], "meta[name=generator]")

    if detected:
        print_table(detected, headers=("Category", "Technology", "Evidence"), max_col_width=52)
    else:
        print_warning("No obvious technology fingerprints detected.")

    data = {"url": r.url, "detected": [{"category": c, "name": n, "evidence": e} for c, n, e in detected]}
    session.record("web", "tech", r.url, data, f"{len(detected)} fingerprint(s)")
    return data


def wayback(args: list[str]) -> dict[str, Any] | None:
    """Query the Internet Archive Wayback Machine for snapshots & archived URLs."""
    if not args:
        print_warning("Usage: wayback <url-or-domain>")
        return None
    target = args[0].strip()
    print_section(f"Wayback Machine Archive: {target}")
    try:
        with status_spinner(f"Querying Wayback Machine for {target}..."):
            avail = requests.get(
                "https://archive.org/wayback/available",
                params={"url": target},
                timeout=15,
            ).json()
            cdx_r = requests.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": target if "/" in target else f"{target}/*",
                    "output": "json",
                    "limit": "20",
                    "collapse": "urlkey",
                    "fl": "timestamp,original,statuscode,mimetype",
                },
                timeout=20,
            )
            cdx_rows = cdx_r.json() if cdx_r.ok else []
    except Exception as exc:
        print_error(f"Wayback query failed: {exc}")
        return None

    snap = ((avail.get("archived_snapshots") or {}).get("closest")) or {}
    if snap:
        print_kv("Closest Snapshot", snap.get("timestamp"))
        print_kv("Snapshot URL", snap.get("url"))
        print_kv("Status", snap.get("status"))
    else:
        print_info("No closest snapshot returned by availability API.")

    parsed_rows = []
    if isinstance(cdx_rows, list) and len(cdx_rows) > 1:
        for row in cdx_rows[1:]:
            parsed_rows.append((row[0], row[2], row[3], row[1]))
        print_section(f"Archived URLs ({len(parsed_rows)} sample)")
        print_table(parsed_rows, headers=("Timestamp", "Code", "MIME", "Original URL"), max_col_width=56)

    data = {"target": target, "closest": snap, "sample_urls": [r[3] for r in parsed_rows]}
    session.record("web", "wayback", target, data, f"{len(parsed_rows)} archived URL(s)")
    return data


def paste(args: list[str]) -> None:
    """Search recent public pastes via psbdmp.ws (best-effort, no key required)."""
    if not args:
        print_warning("Usage: paste <query>")
        return
    query = " ".join(args)
    print_section(f"Paste Search: {query}")
    try:
        with status_spinner(f"Searching public pastes for '{query}'..."):
            r = requests.post(
                "https://psbdmp.ws/api/v3/search",
                json={"q": query},
                headers={"User-Agent": UA, "Content-Type": "application/json"},
                timeout=20,
            )
            r.raise_for_status()
    except requests.RequestException as exc:
        print_error(f"Paste search failed: {exc}")
        return
    try:
        data = r.json()
    except ValueError:
        print_error("Paste API returned non-JSON response (rate-limited or Cloudflare-challenged).")
        return
    items = data.get("data") or []
    if not items:
        print_warning("No pastes matched.")
        return
    rows = [
        (
            it.get("id", "?"),
            it.get("title", "")[:40] or "(untitled)",
            it.get("author", "?")[:30],
            it.get("date", "?"),
        )
        for it in items[:30]
    ]
    print_table(rows, headers=("ID", "Title", "Author", "Date"))
    session.record("web", "paste", query, {"count": len(rows), "items": items[:30]}, f"{len(rows)} paste(s)")


def run(args: list[str]) -> None:
    """Dispatch: headers <url> | scrape <url> | tech <url> | wayback <url> | paste <query>"""
    if not args:
        print_warning("Usage: headers <url> | scrape <url> | tech <url> | wayback <url> | paste <query>")
        return
    cmd, rest = args[0].lower(), args[1:]
    if cmd == "headers":
        headers(rest)
    elif cmd == "scrape":
        scrape(rest)
    elif cmd == "tech":
        tech(rest)
    elif cmd == "wayback":
        wayback(rest)
    elif cmd == "paste":
        paste(rest)
    else:
        print_warning(f"Unknown web command: {cmd}")
