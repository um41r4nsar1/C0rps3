"""Social & geospatial OSINT: reverse geocoding, GitHub, Reddit, and Twitter/X."""
from __future__ import annotations

from typing import Any

import requests
from geopy.geocoders import Nominatim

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

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


def reverse_geo(args: list[str]) -> dict[str, Any] | None:
    """Reverse geocode lat,lon to an address. Usage: reverse <lat>,<lon>"""
    if not args:
        print_warning("Usage: reverse <lat>,<lon>   e.g. reverse 37.7749,-122.4194")
        return None
    raw = " ".join(args).replace(" ", "")
    if "," not in raw:
        print_warning("Expected lat,lon")
        return None
    try:
        lat_s, lon_s = raw.split(",", 1)
        lat, lon = float(lat_s), float(lon_s)
    except ValueError:
        print_error("Invalid lat/lon")
        return None

    print_section(f"Reverse Geocode: {lat}, {lon}")
    try:
        with status_spinner("Querying Nominatim OpenStreetMap..."):
            geocoder = Nominatim(user_agent="C0rps3-OSINT/2.0")
            location = geocoder.reverse((lat, lon), language="en", timeout=15)
    except Exception as exc:
        print_error(f"Geocoder error: {exc}")
        return None
    if not location:
        print_warning("No address found.")
        return None

    addr_parts = location.raw.get("address") or {}
    print_kv("Full Address", location.address)
    print_kv("Lat/Lon", f"{location.latitude}, {location.longitude}")
    print_kv("OSM Map", f"https://www.openstreetmap.org/?mlat={location.latitude}&mlon={location.longitude}#map=16/{location.latitude}/{location.longitude}")
    for key in ("road", "suburb", "city", "town", "state", "postcode", "country", "country_code"):
        if addr_parts.get(key):
            print_kv(key.title(), addr_parts[key])

    data = {
        "lat": location.latitude,
        "lon": location.longitude,
        "address": location.address,
        "details": addr_parts,
    }
    session.record("social", "reverse", f"{lat},{lon}", data, location.address)
    return data


def github(args: list[str]) -> dict[str, Any] | None:
    """Deep GitHub user OSINT via public REST API (no key required)."""
    if not args:
        print_warning("Usage: github <username>")
        return None
    username = args[0].lstrip("@").strip()
    print_section(f"GitHub Intelligence: @{username}")
    hdrs = {"User-Agent": "C0rps3-OSINT/2.0", "Accept": "application/vnd.github+json"}

    try:
        with status_spinner(f"Fetching GitHub profile & activity for {username}..."):
            u_resp = requests.get(f"https://api.github.com/users/{username}", headers=hdrs, timeout=12)
            if u_resp.status_code == 404:
                print_warning(f"GitHub user '{username}' not found.")
                return None
            u_resp.raise_for_status()
            profile = u_resp.json()

            repos_r = requests.get(
                f"https://api.github.com/users/{username}/repos",
                params={"sort": "updated", "per_page": 10},
                headers=hdrs,
                timeout=12,
            )
            repos = repos_r.json() if repos_r.ok else []

            events_r = requests.get(
                f"https://api.github.com/users/{username}/events/public",
                params={"per_page": 30},
                headers=hdrs,
                timeout=12,
            )
            events = events_r.json() if events_r.ok else []
    except requests.RequestException as exc:
        print_error(f"GitHub API failed: {exc}")
        return None

    # Extract any public commit author emails/names from PushEvents
    commit_identities: set[str] = set()
    if isinstance(events, list):
        for ev in events:
            if ev.get("type") == "PushEvent":
                for c in (ev.get("payload") or {}).get("commits", []):
                    author = c.get("author") or {}
                    email = author.get("email")
                    name = author.get("name")
                    if email and "users.noreply.github.com" not in email:
                        commit_identities.add(f"{name} <{email}>" if name else email)

    for label, key in (
        ("Login", "login"),
        ("Name", "name"),
        ("Bio", "bio"),
        ("Company", "company"),
        ("Location", "location"),
        ("Blog / URL", "blog"),
        ("Public Email", "email"),
        ("Twitter", "twitter_username"),
        ("Public Repos", "public_repos"),
        ("Public Gists", "public_gists"),
        ("Followers", "followers"),
        ("Following", "following"),
        ("Created", "created_at"),
    ):
        if profile.get(key) not in (None, ""):
            print_kv(label, profile[key])

    if commit_identities:
        print_kv("Commit Emails", sorted(commit_identities))

    if isinstance(repos, list) and repos:
        print_section(f"Recent Repositories ({len(repos)})")
        rows = [
            (
                rp.get("name", "?"),
                rp.get("language") or "-",
                rp.get("stargazers_count", 0),
                (rp.get("description") or "")[:45],
            )
            for rp in repos
        ]
        print_table(rows, headers=("Repo", "Lang", "Stars", "Description"))

    data = {
        "login": profile.get("login"),
        "name": profile.get("name"),
        "location": profile.get("location"),
        "company": profile.get("company"),
        "email": profile.get("email"),
        "commit_identities": sorted(commit_identities),
        "public_repos": profile.get("public_repos"),
        "followers": profile.get("followers"),
    }
    session.record("social", "github", username, data, f"{profile.get('public_repos', 0)} repos, {len(commit_identities)} commit email(s)")
    return data


def reddit(args: list[str]) -> dict[str, Any] | None:
    """Public Reddit user intelligence via about.json (no key required)."""
    if not args:
        print_warning("Usage: reddit <username>")
        return None
    username = args[0].lstrip("u/").strip()
    print_section(f"Reddit Intelligence: u/{username}")
    try:
        with status_spinner(f"Fetching Reddit profile u/{username}..."):
            r = requests.get(
                f"https://www.reddit.com/user/{username}/about.json",
                headers={"User-Agent": "C0rps3-OSINT/2.0 (by /u/c0rps3)"},
                timeout=12,
            )
        if r.status_code == 404:
            print_warning(f"Reddit user u/{username} not found.")
            return None
        r.raise_for_status()
        d = (r.json() or {}).get("data") or {}
    except Exception as exc:
        print_error(f"Reddit lookup failed: {exc}")
        return None

    if not d:
        print_warning("No user data returned.")
        return None

    print_kv("Username", d.get("name"))
    print_kv("ID", d.get("id"))
    print_kv("Link Karma", d.get("link_karma"))
    print_kv("Comment Karma", d.get("comment_karma"))
    print_kv("Total Karma", d.get("total_karma"))
    print_kv("Verified Email", d.get("has_verified_email"))
    print_kv("Is Mod", d.get("is_mod"))
    print_kv("Suspended", d.get("is_suspended", False))
    sub = d.get("subreddit") or {}
    if sub.get("public_description"):
        print_kv("Bio", sub["public_description"][:140])

    session.record("social", "reddit", username, d, f"karma={d.get('total_karma')}")
    return d


def twitter(args: list[str]) -> dict[str, Any] | None:
    """Look up a Twitter/X user by handle. Requires TWITTER_BEARER in .env."""
    if not args:
        print_warning("Usage: twitter <handle>")
        return None
    handle = args[0].lstrip("@")
    bearer = need(config.get_twitter_bearer(), "TWITTER_BEARER")
    if not bearer:
        print_warning("Set TWITTER_BEARER in .env (get one at developer.twitter.com).")
        return None
    print_section(f"Twitter/X Lookup: @{handle}")
    url = f"https://api.twitter.com/2/users/by/username/{handle}"
    params = {"user.fields": "id,name,username,description,location,public_metrics,verified,created_at"}
    headers = {"Authorization": f"Bearer {bearer}", "User-Agent": UA}
    try:
        with status_spinner(f"Querying X API for @{handle}..."):
            r = requests.get(url, headers=headers, params=params, timeout=15)
    except requests.RequestException as exc:
        print_error(f"Twitter API error: {exc}")
        return None
    if r.status_code == 401:
        print_error("Twitter rejected the bearer token (401). Check TWITTER_BEARER.")
        return None
    if r.status_code == 429:
        print_error("Rate-limited by Twitter API. Slow down.")
        return None
    if not r.ok:
        print_error(f"Twitter returned {r.status_code}: {r.text[:200]}")
        return None
    data = (r.json() or {}).get("data") or {}
    if not data:
        print_warning("No user found.")
        return None
    print_kv("ID", data.get("id"))
    print_kv("Name", data.get("name"))
    print_kv("Handle", "@" + data.get("username", ""))
    print_kv("Verified", data.get("verified"))
    print_kv("Created", data.get("created_at"))
    print_kv("Description", (data.get("description") or "(none)")[:200])
    print_kv("Location", data.get("location") or "(none)")
    metrics = data.get("public_metrics") or {}
    for k in ("followers_count", "following_count", "tweet_count", "listed_count"):
        if k in metrics:
            print_kv(k, metrics[k])

    session.record("social", "twitter", handle, data, f"@{handle}")
    return data


def run(args: list[str]) -> None:
    """Dispatch: reverse <lat,lon> | github <u> | reddit <u> | twitter <handle>"""
    if not args:
        print_warning("Usage: reverse <lat,lon> | github <u> | reddit <u> | twitter <handle>")
        return
    cmd, rest = args[0].lower(), args[1:]
    if cmd in ("geo", "reverse"):
        reverse_geo(rest)
    elif cmd == "github":
        github(rest)
    elif cmd == "reddit":
        reddit(rest)
    elif cmd == "twitter":
        twitter(rest)
    else:
        print_warning(f"Unknown social command: {cmd}")
