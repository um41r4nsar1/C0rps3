"""Identity intelligence: concurrent username OSINT, email profiling, and phone forensics."""
from __future__ import annotations

import hashlib
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import dns.resolver
import phonenumbers
from phonenumbers import carrier, geocoder, region_code_for_number, timezone as pn_tz
import requests

from . import config
from utils.output import (
    make_progress,
    need,
    print_error,
    print_info,
    print_kv,
    print_section,
    print_success,
    print_table,
    print_warning,
    status_spinner,
)
from utils.session import session

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
HEADERS = {"User-Agent": UA}

# (platform, check_url, profile_url, mode, not_found_marker)
# mode: "status" (200=found, 404=not found), "json_nonempty", "marker" (200 without marker=found)
USERNAME_SITES: list[tuple[str, str, str, str, str]] = [
    ("GitHub",       "https://api.github.com/users/{u}",                        "https://github.com/{u}",                    "status", ""),
    ("GitLab",       "https://gitlab.com/api/v4/users?username={u}",            "https://gitlab.com/{u}",                    "json_nonempty", ""),
    ("Reddit",       "https://www.reddit.com/user/{u}/about.json",              "https://www.reddit.com/user/{u}/",          "status", ""),
    ("HackerNews",   "https://hacker-news.firebaseio.com/v0/user/{u}.json",     "https://news.ycombinator.com/user?id={u}",  "json_notnull", ""),
    ("Dev.to",       "https://dev.to/api/users/by_username?url={u}",            "https://dev.to/{u}",                        "status", ""),
    ("Keybase",      "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "https://keybase.io/{u}",                "keybase", ""),
    ("PyPI",         "https://pypi.org/user/{u}/",                              "https://pypi.org/user/{u}/",                "status", ""),
    ("npm",          "https://www.npmjs.com/~{u}",                              "https://www.npmjs.com/~{u}",                "status", ""),
    ("DockerHub",    "https://hub.docker.com/v2/users/{u}/",                    "https://hub.docker.com/u/{u}",              "status", ""),
    ("Replit",       "https://replit.com/@{u}",                                 "https://replit.com/@{u}",                   "status", ""),
    ("Codepen",      "https://codepen.io/{u}",                                  "https://codepen.io/{u}",                    "status", ""),
    ("Medium",       "https://medium.com/@{u}",                                 "https://medium.com/@{u}",                   "status", ""),
    ("Substack",     "https://substack.com/@{u}",                               "https://substack.com/@{u}",                 "status", ""),
    ("Hashnode",     "https://hashnode.com/@{u}",                               "https://hashnode.com/@{u}",                 "status", ""),
    ("Gravatar",     "https://en.gravatar.com/{u}.json",                        "https://gravatar.com/{u}",                  "status", ""),
    ("Pastebin",     "https://pastebin.com/u/{u}",                              "https://pastebin.com/u/{u}",                "status", ""),
    ("TryHackMe",    "https://tryhackme.com/p/{u}",                             "https://tryhackme.com/p/{u}",               "status", ""),
    ("Kaggle",       "https://www.kaggle.com/{u}",                              "https://www.kaggle.com/{u}",                "status", ""),
    ("Mastodon.soc", "https://mastodon.social/api/v1/accounts/lookup?acct={u}", "https://mastodon.social/@{u}",              "status", ""),
    ("Bluesky",      "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", "https://bsky.app/profile/{u}.bsky.social", "status", ""),
    ("Twitch",       "https://www.twitch.tv/{u}",                               "https://www.twitch.tv/{u}",                 "marker", "Sorry. Unless you've got a time machine"),
    ("YouTube",      "https://www.youtube.com/@{u}",                            "https://www.youtube.com/@{u}",              "status", ""),
    ("Pinterest",    "https://www.pinterest.com/{u}/",                          "https://www.pinterest.com/{u}/",            "status", ""),
    ("GitHub Gist",  "https://gist.github.com/{u}",                             "https://gist.github.com/{u}",               "status", ""),
    ("Linktree",     "https://linktr.ee/{u}",                                   "https://linktr.ee/{u}",                     "status", ""),
    ("Patreon",      "https://www.patreon.com/{u}",                             "https://www.patreon.com/{u}",               "status", ""),
    ("HuggingFace",  "https://huggingface.co/{u}",                              "https://huggingface.co/{u}",                "status", ""),
    ("crates.io",    "https://crates.io/api/v1/users/{u}",                      "https://crates.io/users/{u}",               "status", ""),
]

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "temp-mail.org",
    "tempmail.com", "yopmail.com", "throwawaymail.com", "getnada.com",
    "trashmail.com", "sharklasers.com", "dispostable.com", "maildrop.cc",
    "mintemail.com", "fakeinbox.com", "moakt.com", "mohmal.com",
}


def _check_username(
    site: str, check_url: str, profile_url: str, mode: str, marker: str, username: str
) -> tuple[str, str, str]:
    """Check one platform and return (platform, profile_url, status)."""
    url = check_url.format(u=username)
    prof = profile_url.format(u=username)
    try:
        r = requests.get(url, headers=HEADERS, timeout=8, allow_redirects=True)
        if mode == "json_nonempty":
            if r.status_code == 200:
                data = r.json()
                return (site, prof, "FOUND" if isinstance(data, list) and len(data) > 0 else "NOT FOUND")
            return (site, prof, f"HTTP {r.status_code}")
        if mode == "json_notnull":
            if r.status_code == 200:
                return (site, prof, "FOUND" if r.json() is not None else "NOT FOUND")
            return (site, prof, f"HTTP {r.status_code}")
        if mode == "keybase":
            if r.status_code == 200:
                them = (r.json() or {}).get("them") or []
                return (site, prof, "FOUND" if them and them[0] is not None else "NOT FOUND")
            return (site, prof, f"HTTP {r.status_code}")
        if mode == "marker":
            if r.status_code == 404:
                return (site, prof, "NOT FOUND")
            if r.status_code == 200:
                return (site, prof, "NOT FOUND" if marker.lower() in r.text.lower() else "FOUND")
            return (site, prof, f"HTTP {r.status_code}")

        if r.status_code == 200:
            return (site, prof, "FOUND")
        if r.status_code == 404:
            return (site, prof, "NOT FOUND")
        return (site, prof, f"HTTP {r.status_code}")
    except requests.RequestException as exc:
        return (site, prof, f"ERROR ({exc.__class__.__name__})")


def user(args: list[str]) -> list[tuple[str, str, str]] | None:
    if not args:
        print_warning("Usage: user <username> [--all]")
        return None
    show_all = "--all" in args or "-a" in args
    clean_args = [a for a in args if a not in ("--all", "-a")]
    if not clean_args:
        print_warning("Usage: user <username> [--all]")
        return None
    username = clean_args[0].lstrip("@").strip()

    print_section(f"Username Enumeration: {username}", f"{len(USERNAME_SITES)} platforms")
    results: list[tuple[str, str, str]] = []

    with make_progress(f"Scanning {username}") as progress:
        task = progress.add_task("sites", total=len(USERNAME_SITES))
        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = [
                pool.submit(_check_username, site, curl, purl, mode, marker, username)
                for site, curl, purl, mode, marker in USERNAME_SITES
            ]
            for fut in as_completed(futures):
                results.append(fut.result())
                progress.advance(task)

    results.sort(key=lambda r: (0 if r[2] == "FOUND" else 1 if r[2] == "NOT FOUND" else 2, r[0].lower()))
    found_rows = [r for r in results if r[2] == "FOUND"]
    unknown_rows = [r for r in results if r[2] not in ("FOUND", "NOT FOUND")]

    print_kv("Checked", len(results))
    print_kv("Found", len(found_rows))
    print_kv("Not Found", sum(1 for r in results if r[2] == "NOT FOUND"))
    if unknown_rows:
        print_kv("Rate-limited/Other", len(unknown_rows))

    display_rows = results if show_all else (found_rows or results)
    if found_rows or show_all:
        print_table(display_rows, headers=("Platform", "Profile URL", "Status"), max_col_width=64)
        if not show_all and len(results) > len(found_rows):
            print_info("Pass '--all' to display all checked platforms.")
    else:
        print_warning("No confirmed profiles found (pass '--all' to inspect HTTP statuses).")

    session.record(
        "people",
        "user",
        username,
        {"username": username, "found": [{"platform": p, "url": u} for p, u, _ in found_rows]},
        f"{len(found_rows)}/{len(results)} platforms matched",
    )
    return results


def _email_domain_checks(domain: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "disposable": domain in DISPOSABLE_DOMAINS,
        "mx": [],
        "spf": False,
        "dmarc": False,
    }
    try:
        mx_ans = dns.resolver.resolve(domain, "MX", raise_on_no_answer=False, lifetime=6)
        info["mx"] = sorted(
            [f"{r.preference} {r.exchange.to_text().rstrip('.')}" for r in mx_ans]
        )
    except Exception:
        pass
    try:
        txt_ans = dns.resolver.resolve(domain, "TXT", raise_on_no_answer=False, lifetime=6)
        info["spf"] = any("v=spf1" in r.to_text().lower() for r in txt_ans)
    except Exception:
        pass
    try:
        dmarc_ans = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", raise_on_no_answer=False, lifetime=6)
        info["dmarc"] = bool(list(dmarc_ans))
    except Exception:
        pass
    return info


def email(args: list[str]) -> dict[str, Any] | None:
    """Email intelligence: syntax, MX/SPF/DMARC, disposable, Gravatar, connected accounts, and HIBP."""
    if not args:
        print_warning("Usage: email <address> [--all] [--no-enum]")
        return None
    show_all = "--all" in args or "-a" in args
    skip_enum = "--no-enum" in args
    clean_args = [a for a in args if a not in ("--all", "-a", "--no-enum")]
    if not clean_args:
        print_warning("Usage: email <address> [--all] [--no-enum]")
        return None
    address = clean_args[0].strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
        print_error(f"Invalid email syntax: {address}")
        return None

    local, domain = address.split("@", 1)
    print_section(f"Email Intelligence: {address}")

    with status_spinner("Checking mail server DNS, Gravatar, and GitHub..."):
        dom_info = _email_domain_checks(domain)
        md5_hash = hashlib.md5(address.encode("utf-8")).hexdigest()

        gravatar_info: dict[str, Any] = {"found": False, "hash": md5_hash}
        try:
            gr = requests.get(f"https://en.gravatar.com/{md5_hash}.json", headers=HEADERS, timeout=8)
            if gr.status_code == 200:
                entry = (gr.json().get("entry") or [{}])[0]
                gravatar_info = {
                    "found": True,
                    "hash": md5_hash,
                    "username": entry.get("preferredUsername"),
                    "display_name": entry.get("displayName"),
                    "profile_url": entry.get("profileUrl"),
                    "location": entry.get("currentLocation"),
                }
        except Exception:
            pass

        github_users: list[str] = []
        try:
            gh = requests.get(
                "https://api.github.com/search/users",
                params={"q": f"{address} in:email"},
                headers={"User-Agent": "C0rps3-OSINT/2.0"},
                timeout=8,
            )
            if gh.status_code == 200:
                github_users = [u.get("login", "") for u in (gh.json().get("items") or [])[:5]]
        except Exception:
            pass

    print_kv("Local Part", local)
    print_kv("Domain", domain)
    print_kv("Disposable", dom_info["disposable"])
    print_kv("MX Records", dom_info["mx"] or "(none)")
    print_kv("SPF / DMARC", f"SPF={dom_info['spf']}  DMARC={dom_info['dmarc']}")
    print_kv("Gravatar Hash", md5_hash)
    if gravatar_info.get("found"):
        print_kv(
            "Gravatar Profile",
            f"{gravatar_info.get('display_name') or gravatar_info.get('username')} -> {gravatar_info.get('profile_url')}",
        )
    else:
        print_kv("Gravatar Profile", "Not found")
    print_kv("GitHub Matches", github_users or "(none)")

    hibp_result: Any = None
    key = config.get_hibp_key()
    if key:
        print_section(f"HaveIBeenPwned Breach Check: {address}")
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{address}"
        headers = {"hibp-api-key": key, "User-Agent": "C0rps3-OSINT/2.0"}
        try:
            r = requests.get(url, headers=headers, params={"truncateResponse": "false"}, timeout=15)
            if r.status_code == 404:
                print_success("No breaches found in HIBP.")
                hibp_result = []
            elif r.status_code == 401:
                print_error("HIBP rejected the API key (401). Check HIBP_API_KEY.")
            elif r.status_code == 429:
                print_error("Rate-limited by HIBP. Slow down.")
            elif not r.ok:
                print_error(f"HIBP returned {r.status_code}: {r.text[:200]}")
            else:
                breaches = r.json()
                rows = [
                    (
                        b.get("Name", "?"),
                        b.get("BreachDate", "?"),
                        b.get("PwnCount", "?"),
                        ", ".join(b.get("DataClasses", [])),
                    )
                    for b in breaches
                ]
                print_kv("Breaches", len(rows))
                print_table(rows, headers=("Name", "Date", "PwnCount", "Data Classes"))
                hibp_result = [b.get("Name") for b in breaches]
        except requests.RequestException as exc:
            print_error(f"HIBP request failed: {exc}")
    else:
        print_info("HIBP breach check skipped (set HIBP_API_KEY in .env to enable).")

    enum_result: Any = None
    if not skip_enum:
        from . import email_enum

        enum_result = email_enum.enumerate_accounts(address, show_all=show_all)

    data = {
        "email": address,
        "domain": dom_info,
        "gravatar": gravatar_info,
        "github_users": github_users,
        "hibp_breaches": hibp_result,
        "connected_accounts": enum_result.get("connected") if isinstance(enum_result, dict) else None,
    }
    session.record("people", "email", address, data, f"MX={len(dom_info['mx'])}, Gravatar={gravatar_info['found']}")
    return data


def phone(args: list[str]) -> dict[str, Any] | None:
    if not args:
        print_warning("Usage: phone <number>   e.g. phone +14155551234")
        return None
    raw = " ".join(args).strip()
    print_section(f"Phone Forensics: {raw}")
    try:
        parsed = phonenumbers.parse(raw, None)
    except phonenumbers.NumberParseException as exc:
        print_error(f"Parse failed: {exc}")
        return None

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    natl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    rfc = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)
    country = phone_region_country_name(parsed)
    carr = carrier_name(parsed)
    ltype = line_type(parsed)
    tzs = list(pn_tz.time_zones_for_number(parsed))
    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)

    print_kv("E.164", e164)
    print_kv("International", intl)
    print_kv("National", natl)
    print_kv("RFC3966", rfc)
    print_kv("Country", f"{country} (+{parsed.country_code})")
    print_kv("Carrier", carr)
    print_kv("Line Type", ltype)
    print_kv("Timezones", tzs)
    print_kv("Valid", valid)
    print_kv("Possible", possible)

    data = {
        "e164": e164,
        "international": intl,
        "national": natl,
        "country": country,
        "country_code": parsed.country_code,
        "carrier": carr,
        "line_type": ltype,
        "timezones": tzs,
        "valid": valid,
        "possible": possible,
    }
    session.record("people", "phone", e164, data, f"{country} ({ltype}, {carr})")
    return data


def phone_region_country_name(num) -> str:
    """Best-effort country/region name for the parsed number."""
    try:
        code = region_code_for_number(num)
        name = geocoder.description_for_number(num, "en")
        return f"{name} [{code}]" if name else code or "?"
    except Exception:
        return "?"


def carrier_name(num) -> str:
    try:
        return carrier.name_for_number(num, "en") or "?"
    except Exception:
        return "?"


def line_type(num) -> str:
    try:
        t = phonenumbers.number_type(num)
        return {
            phonenumbers.PhoneNumberType.MOBILE: "mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "fixed line",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed/mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "toll-free",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium-rate",
            phonenumbers.PhoneNumberType.VOIP: "voip",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal",
            phonenumbers.PhoneNumberType.PAGER: "pager",
            phonenumbers.PhoneNumberType.UAN: "UAN",
            phonenumbers.PhoneNumberType.VOICEMAIL: "voicemail",
            phonenumbers.PhoneNumberType.UNKNOWN: "unknown",
        }.get(t, "?")
    except Exception:
        return "?"


def run(args: list[str]) -> None:
    """Dispatch: user <u> | email <addr> | emailenum <addr> | phone <num>"""
    if not args:
        print_warning("Usage: user <u> [--all] | email <addr> | emailenum <addr> | phone <num>")
        return
    cmd, rest = args[0].lower(), args[1:]
    if cmd == "user":
        user(rest)
    elif cmd == "email":
        email(rest)
    elif cmd == "emailenum":
        from . import email_enum

        email_enum.run(rest)
    elif cmd == "phone":
        phone(rest)
    else:
        print_warning(f"Unknown people command: {cmd}")
