"""Connected-account enumeration for an email address using silent public OSINT endpoints."""
from __future__ import annotations

import hashlib
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

import requests

from utils.output import (
    make_progress,
    print_error,
    print_info,
    print_kv,
    print_section,
    print_table,
    print_warning,
)
from utils.session import session

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
HEADERS = {"User-Agent": UA}
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def _check_github_users(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://api.github.com/search/users",
            params={"q": f"{email} in:email"},
            headers={**HEADERS, "Accept": "application/vnd.github+json"},
            timeout=8,
        )
        if r.status_code == 200:
            items = r.json().get("items") or []
            if items:
                logins = ", ".join(u.get("login", "?") for u in items[:3])
                url = items[0].get("html_url", "")
                return ("GitHub (Profile)", "Developer", "FOUND", f"{logins} ({url})")
            return ("GitHub (Profile)", "Developer", "NOT FOUND", "-")
        return ("GitHub (Profile)", "Developer", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("GitHub (Profile)", "Developer", f"ERROR ({exc.__class__.__name__})", "-")


def _check_github_commits(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://api.github.com/search/commits",
            params={"q": f"author-email:{email}", "per_page": 3},
            headers={**HEADERS, "Accept": "application/vnd.github+json"},
            timeout=8,
        )
        if r.status_code == 200:
            data = r.json()
            total = int(data.get("total_count") or 0)
            if total > 0:
                items = data.get("items") or []
                authors = sorted({
                    (it.get("author") or {}).get("login")
                    or (it.get("commit") or {}).get("author", {}).get("name", "?")
                    for it in items
                })
                return ("GitHub (Commits)", "Developer", "FOUND", f"{total} commit(s); authors: {', '.join(authors[:3])}")
            return ("GitHub (Commits)", "Developer", "NOT FOUND", "-")
        return ("GitHub (Commits)", "Developer", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("GitHub (Commits)", "Developer", f"ERROR ({exc.__class__.__name__})", "-")


def _check_gravatar(email: str) -> tuple[str, str, str, str]:
    md5 = hashlib.md5(email.encode("utf-8")).hexdigest()
    try:
        r = requests.get(f"https://en.gravatar.com/{md5}.json", headers=HEADERS, timeout=8)
        if r.status_code == 200:
            entry = (r.json().get("entry") or [{}])[0]
            name = entry.get("displayName") or entry.get("preferredUsername") or md5
            prof = entry.get("profileUrl") or f"https://gravatar.com/{md5}"
            return ("Gravatar", "Identity", "FOUND", f"{name} ({prof})")
        av = requests.head(f"https://www.gravatar.com/avatar/{md5}?d=404", headers=HEADERS, timeout=6)
        if av.status_code == 200:
            return ("Gravatar", "Identity", "FOUND", f"Custom avatar (hash {md5})")
        return ("Gravatar", "Identity", "NOT FOUND", "-")
    except requests.RequestException as exc:
        return ("Gravatar", "Identity", f"ERROR ({exc.__class__.__name__})", "-")


def _check_twitter(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://api.twitter.com/i/users/email_available.json",
            params={"email": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("taken") is True:
                return ("Twitter / X", "Social", "FOUND", "Email registered on X")
            if data.get("taken") is False:
                return ("Twitter / X", "Social", "NOT FOUND", "-")
        return ("Twitter / X", "Social", f"HTTP {r.status_code}", "-")
    except (requests.RequestException, ValueError) as exc:
        return ("Twitter / X", "Social", f"ERROR ({exc.__class__.__name__})", "-")


def _check_wordpress(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            f"https://public-api.wordpress.com/rest/v1.1/users/{email}/auth-options",
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            return ("WordPress.com", "Publishing", "FOUND", "Account active (passwordless/auth options)")
        if r.status_code == 403 and "email_login_not_allowed" in r.text:
            return ("WordPress.com", "Publishing", "FOUND", "Account registered (username login required)")
        if r.status_code == 404:
            return ("WordPress.com", "Publishing", "NOT FOUND", "-")
        return ("WordPress.com", "Publishing", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("WordPress.com", "Publishing", f"ERROR ({exc.__class__.__name__})", "-")


def _check_spotify(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://spclient.wg.spotify.com/signup/public/v1/account",
            params={"validate": "1", "email": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            data = r.json()
            status = data.get("status")
            err_text = str(data.get("errors", "")).lower()
            if status == 20 or "already registered" in err_text:
                return ("Spotify", "Media", "FOUND", "Email registered on Spotify")
            if status == 1:
                return ("Spotify", "Media", "NOT FOUND", "-")
            return ("Spotify", "Media", f"WARN (status {status})", "-")
        return ("Spotify", "Media", f"HTTP {r.status_code}", "-")
    except (requests.RequestException, ValueError) as exc:
        return ("Spotify", "Media", f"ERROR ({exc.__class__.__name__})", "-")


def _check_snapchat(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.post(
            "https://bitmoji.api.snapchat.com/api/user/find",
            json={"email": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            return ("Snapchat / Bitmoji", "Social", "FOUND", r.text.strip()[:50] or "Account linked")
        if r.status_code == 204:
            return ("Snapchat / Bitmoji", "Social", "NOT FOUND", "-")
        return ("Snapchat / Bitmoji", "Social", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("Snapchat / Bitmoji", "Social", f"ERROR ({exc.__class__.__name__})", "-")


def _check_chess(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.post(
            "https://www.chess.com/callback/email/available",
            params={"email": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code in (200, 226):
            data = r.json()
            if data.get("isEmailAvailable") is False:
                return ("Chess.com", "Gaming", "FOUND", data.get("reason", "Email in use"))
            if data.get("isEmailAvailable") is True:
                return ("Chess.com", "Gaming", "NOT FOUND", "-")
        return ("Chess.com", "Gaming", f"HTTP {r.status_code}", "-")
    except (requests.RequestException, ValueError) as exc:
        return ("Chess.com", "Gaming", f"ERROR ({exc.__class__.__name__})", "-")


def _check_duolingo(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://www.duolingo.com/2017-06-30/users",
            params={"email": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            users = r.json().get("users") or []
            if users:
                uname = users[0].get("username") or users[0].get("name") or "active"
                return ("Duolingo", "Education", "FOUND", f"username: {uname}")
            return ("Duolingo", "Education", "NOT FOUND", "-")
        return ("Duolingo", "Education", f"HTTP {r.status_code}", "-")
    except (requests.RequestException, ValueError) as exc:
        return ("Duolingo", "Education", f"ERROR ({exc.__class__.__name__})", "-")


def _check_lastpass(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.post(
            "https://lastpass.com/create_account.php",
            data={"check": "avail", "username": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            body = r.text.strip().lower()
            if body == "no":
                return ("LastPass", "Security", "FOUND", "Account registered")
            if body == "ok":
                return ("LastPass", "Security", "NOT FOUND", "-")
        return ("LastPass", "Security", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("LastPass", "Security", f"ERROR ({exc.__class__.__name__})", "-")


def _check_proton(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://api.protonmail.ch/pks/lookup",
            params={"op": "index", "options": "mr", "search": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200 and "pub:" in r.text:
            pubs = [ln.split(":")[1][:16] for ln in r.text.splitlines() if ln.startswith("pub:")]
            return ("ProtonMail PGP", "Email / Crypto", "FOUND", f"PGP key(s): {', '.join(pubs[:2])}")
        if r.status_code in (200, 404):
            return ("ProtonMail PGP", "Email / Crypto", "NOT FOUND", "-")
        return ("ProtonMail PGP", "Email / Crypto", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("ProtonMail PGP", "Email / Crypto", f"ERROR ({exc.__class__.__name__})", "-")


def _check_openpgp(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            f"https://keys.openpgp.org/vks/v1/by-email/{email}",
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200:
            return ("keys.openpgp.org", "Email / Crypto", "FOUND", "Verified public PGP key published")
        if r.status_code == 404:
            return ("keys.openpgp.org", "Email / Crypto", "NOT FOUND", "-")
        return ("keys.openpgp.org", "Email / Crypto", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("keys.openpgp.org", "Email / Crypto", f"ERROR ({exc.__class__.__name__})", "-")


def _check_ubuntu_pgp(email: str) -> tuple[str, str, str, str]:
    try:
        r = requests.get(
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"op": "index", "options": "mr", "search": email},
            headers=HEADERS,
            timeout=8,
        )
        if r.status_code == 200 and "pub:" in r.text:
            pubs = [ln.split(":")[1][:16] for ln in r.text.splitlines() if ln.startswith("pub:")]
            uids = [ln.split(":")[1] for ln in r.text.splitlines() if ln.startswith("uid:") and len(ln.split(":")) > 1]
            detail = f"{len(pubs)} key(s)"
            if uids:
                detail += f" ({uids[0][:40]})"
            return ("Ubuntu Keyserver", "Email / Crypto", "FOUND", detail)
        if r.status_code in (200, 404):
            return ("Ubuntu Keyserver", "Email / Crypto", "NOT FOUND", "-")
        return ("Ubuntu Keyserver", "Email / Crypto", f"HTTP {r.status_code}", "-")
    except requests.RequestException as exc:
        return ("Ubuntu Keyserver", "Email / Crypto", f"ERROR ({exc.__class__.__name__})", "-")


EMAIL_ACCOUNT_CHECKS: tuple[Callable[[str], tuple[str, str, str, str]], ...] = (
    _check_github_users,
    _check_github_commits,
    _check_gravatar,
    _check_twitter,
    _check_wordpress,
    _check_spotify,
    _check_snapchat,
    _check_chess,
    _check_duolingo,
    _check_lastpass,
    _check_proton,
    _check_openpgp,
    _check_ubuntu_pgp,
)


def enumerate_accounts(address: str, show_all: bool = False) -> dict[str, Any] | None:
    """Concurrently enumerate connected public accounts for an email address."""
    clean = address.strip().lower()
    if not EMAIL_RE.fullmatch(clean):
        print_error(f"Invalid email syntax: {clean}")
        return None

    print_section(f"Connected Accounts Enumeration: {clean}", f"{len(EMAIL_ACCOUNT_CHECKS)} services")
    results: list[tuple[str, str, str, str]] = []

    with make_progress(f"Enumerating {clean}") as progress:
        task = progress.add_task("services", total=len(EMAIL_ACCOUNT_CHECKS))
        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(fn, clean) for fn in EMAIL_ACCOUNT_CHECKS]
            for fut in as_completed(futures):
                results.append(fut.result())
                progress.advance(task)

    results.sort(key=lambda r: (0 if r[2] == "FOUND" else 1 if r[2] == "NOT FOUND" else 2, r[0].lower()))
    found_rows = [r for r in results if r[2] == "FOUND"]
    not_found_count = sum(1 for r in results if r[2] == "NOT FOUND")
    other_count = len(results) - len(found_rows) - not_found_count

    print_kv("Services Checked", len(results))
    print_kv("Connected Found", len(found_rows))
    print_kv("Not Found", not_found_count)
    if other_count:
        print_kv("Rate-limited/Other", other_count)

    display_rows = results if show_all else found_rows
    if display_rows:
        print_table(
            display_rows,
            headers=("Service", "Category", "Status", "Details"),
            max_col_width=58,
        )
        if not show_all and len(results) > len(found_rows):
            print_info("Pass '--all' to display all checked services.")
    else:
        print_warning("No connected accounts detected (pass '--all' to inspect all service responses).")

    payload = {
        "email": clean,
        "checked": len(results),
        "found_count": len(found_rows),
        "connected": [
            {"service": s, "category": c, "details": d}
            for s, c, st, d in found_rows
        ],
    }
    session.record(
        "people",
        "emailenum",
        clean,
        payload,
        f"{len(found_rows)}/{len(results)} connected account(s)",
    )
    return payload


def run(args: list[str]) -> None:
    """Dispatch: emailenum <address> [--all]"""
    if not args:
        print_warning("Usage: emailenum <address> [--all]")
        return
    show_all = "--all" in args or "-a" in args
    clean_args = [a for a in args if a not in ("--all", "-a")]
    if not clean_args:
        print_warning("Usage: emailenum <address> [--all]")
        return
    enumerate_accounts(clean_args[0], show_all=show_all)
