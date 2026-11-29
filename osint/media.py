"""Media & file intelligence: EXIF extraction + GPS decoding + cryptographic hashing & threat lookup."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

import exifread
import requests

from . import config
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

PRIORITY_TAGS = (
    "Image Make", "Image Model", "Image DateTime", "EXIF DateTimeOriginal",
    "EXIF DateTimeDigitized", "GPS GPSLatitude", "GPS GPSLatitudeRef",
    "GPS GPSLongitude", "GPS GPSLongitudeRef", "GPS GPSAltitude",
    "Image Software", "Image Artist", "Image Copyright",
)

MAGIC_SIGS: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF87a image"),
    (b"GIF89a", "GIF89a image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / OOXML / APK / JAR archive"),
    (b"MZ", "Windows PE executable (EXE/DLL)"),
    (b"\x7fELF", "Linux ELF binary"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x1f\x8b\x08", "GZIP archive"),
    (b"RIFF", "RIFF media (WEBP/WAV/AVI)"),
)


def _dms_to_decimal(tag, ref_tag) -> float | None:
    """Convert an ExifRead GPS DMS ratio tag + N/S/E/W ref to signed decimal degrees."""
    try:
        vals = tag.values
        if len(vals) < 3:
            return None
        deg = float(vals[0].num) / float(vals[0].den)
        minutes = float(vals[1].num) / float(vals[1].den)
        sec = float(vals[2].num) / float(vals[2].den)
        dec = deg + minutes / 60.0 + sec / 3600.0
        ref = str(ref_tag).strip().upper() if ref_tag else ""
        if ref in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None


def _file_hashes(path: Path) -> dict[str, str]:
    algos = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512(),
    }
    with path.open("rb") as f:
        while chunk := f.read(65536):
            for h in algos.values():
                h.update(chunk)
    return {k: v.hexdigest() for k, v in algos.items()}


def _detect_magic(path: Path) -> str:
    try:
        with path.open("rb") as f:
            head = f.read(16)
        for sig, desc in MAGIC_SIGS:
            if head.startswith(sig):
                return desc
    except OSError:
        pass
    return "Unknown / Generic binary or text"


def _fmt(tag) -> str:
    try:
        s = str(tag)
        if len(s) > 80:
            s = s[:77] + "..."
        return s
    except Exception:
        return repr(tag)


def exif(args: list[str]) -> dict[str, Any] | None:
    if not args:
        print_warning("Usage: exif <image_path>")
        return None
    raw_path = " ".join(args).strip().strip('"').strip("'")
    path = Path(raw_path)
    if not path.is_file():
        print_error(f"File not found: {raw_path}")
        return None

    print_section(f"EXIF & Media Forensics: {path.name}")
    stat = path.stat()
    hashes = _file_hashes(path)
    print_kv("Path", str(path.resolve()))
    print_kv("Size", f"{stat.st_size:,} bytes")
    print_kv("Detected Type", _detect_magic(path))
    print_kv("SHA-256", hashes["sha256"])

    try:
        with path.open("rb") as f:
            tags = exifread.process_file(f, details=True)
    except Exception as exc:
        print_error(f"Failed to read EXIF: {exc}")
        return None

    if not tags:
        print_warning("No EXIF tags found (may have been stripped).")
        data = {"file": str(path), "size": stat.st_size, "sha256": hashes["sha256"], "tags": {}}
        session.record("media", "exif", path.name, data, "No EXIF tags")
        return data

    shown: set[str] = set()
    extracted: dict[str, str] = {}
    for tag in PRIORITY_TAGS:
        if tag in tags:
            val_s = _fmt(tags[tag])
            print_kv(tag, val_s)
            extracted[tag] = val_s
            shown.add(tag)

    # Decode GPS coordinates if available
    lat = _dms_to_decimal(tags.get("GPS GPSLatitude"), tags.get("GPS GPSLatitudeRef"))
    lon = _dms_to_decimal(tags.get("GPS GPSLongitude"), tags.get("GPS GPSLongitudeRef"))
    gps_coords = None
    if lat is not None and lon is not None:
        gps_coords = {"lat": lat, "lon": lon}
        print_section("Decoded GPS Location")
        print_kv("Decimal", f"{lat}, {lon}")
        print_kv("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}")
        print_kv("Google Maps", f"https://maps.google.com/?q={lat},{lon}")

    remaining = [(k, _fmt(v)) for k, v in tags.items() if k not in shown]
    if remaining:
        print_section(f"Additional EXIF Tags ({len(remaining)})")
        print_table(remaining[:40], headers=("Tag", "Value"), max_col_width=64)
        if len(remaining) > 40:
            print_info(f"Truncated display at 40 of {len(remaining)} additional tags.")

    data = {
        "file": str(path),
        "size": stat.st_size,
        "sha256": hashes["sha256"],
        "gps": gps_coords,
        "priority_tags": extracted,
        "total_tags": len(tags),
    }
    session.record("media", "exif", path.name, data, f"{len(tags)} EXIF tags")
    return data


def _identify_hash_type(value: str) -> list[str]:
    if not re.fullmatch(r"[A-Fa-f0-9]+", value):
        return []
    return {
        32: ["MD5", "NTLM"],
        40: ["SHA-1"],
        64: ["SHA-256"],
        128: ["SHA-512"],
    }.get(len(value), [])


def hash_intel(args: list[str]) -> dict[str, Any] | None:
    """Compute file hashes or inspect a hash against MalwareBazaar & VirusTotal."""
    if not args:
        print_warning("Usage: hash <file_path | hash_value>")
        return None
    target = " ".join(args).strip().strip('"').strip("'")
    path = Path(target)

    lookup_hash: str
    info: dict[str, Any] = {}

    if path.is_file():
        print_section(f"File Hash & Threat Intel: {path.name}")
        hashes = _file_hashes(path)
        info = {
            "file": str(path.resolve()),
            "size": path.stat().st_size,
            "magic": _detect_magic(path),
            **hashes,
        }
        print_kv("Size", f"{info['size']:,} bytes")
        print_kv("Magic Type", info["magic"])
        print_kv("MD5", hashes["md5"])
        print_kv("SHA-1", hashes["sha1"])
        print_kv("SHA-256", hashes["sha256"])
        print_kv("SHA-512", hashes["sha512"])
        lookup_hash = hashes["sha256"]
    else:
        candidates = _identify_hash_type(target)
        if not candidates:
            print_error("Target is neither an existing file nor a valid MD5/SHA1/SHA256/SHA512 hex hash.")
            return None
        print_section(f"Hash Threat Intel: {target}")
        print_kv("Length", f"{len(target)} hex chars")
        print_kv("Possible Algos", candidates)
        lookup_hash = target.lower()
        info = {"hash": lookup_hash, "possible_algos": candidates}

    # Free MalwareBazaar hash check (abuse.ch, no key needed)
    try:
        with status_spinner("Checking MalwareBazaar (abuse.ch)..."):
            r = requests.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", "hash": lookup_hash},
                timeout=12,
            )
        if r.ok:
            mb = r.json()
            q_status = mb.get("query_status")
            if q_status == "ok" and mb.get("data"):
                sample = mb["data"][0]
                print_kv("MalwareBazaar", f"MALICIOUS — {sample.get('signature') or 'Flagged'}")
                print_kv("File Name", sample.get("file_name"))
                print_kv("First Seen", sample.get("first_seen"))
                print_kv("Tags", sample.get("tags") or [])
                info["malwarebazaar"] = {
                    "status": "flagged",
                    "signature": sample.get("signature"),
                    "first_seen": sample.get("first_seen"),
                }
            else:
                print_kv("MalwareBazaar", "Not listed (clean / unknown)")
                info["malwarebazaar"] = {"status": q_status or "not_found"}
    except requests.RequestException as exc:
        print_warning(f"MalwareBazaar check skipped: {exc}")

    # Optional VirusTotal lookup if VT_API_KEY is configured
    vt_key = config.get_vt_key()
    if vt_key:
        try:
            with status_spinner("Checking VirusTotal..."):
                vr = requests.get(
                    f"https://www.virustotal.com/api/v3/files/{lookup_hash}",
                    headers={"x-apikey": vt_key},
                    timeout=12,
                )
            if vr.status_code == 200:
                stats = vr.json()["data"]["attributes"]["last_analysis_stats"]
                print_kv(
                    "VirusTotal",
                    f"malicious={stats.get('malicious', 0)}, suspicious={stats.get('suspicious', 0)}, harmless={stats.get('harmless', 0)}",
                )
                info["virustotal"] = stats
            elif vr.status_code == 404:
                print_kv("VirusTotal", "Hash not found in VT")
            else:
                print_warning(f"VirusTotal returned HTTP {vr.status_code}")
        except requests.RequestException as exc:
            print_warning(f"VirusTotal check failed: {exc}")

    session.record("media", "hash", target, info, "Hash / threat intelligence")
    return info


def run(args: list[str]) -> None:
    """Dispatch: exif <path> | hash <file_or_hash>"""
    if not args:
        print_warning("Usage: exif <image_path> | hash <file_or_hash>")
        return
    if args[0].lower() == "hash":
        hash_intel(args[1:])
    elif args[0].lower() == "exif":
        exif(args[1:])
    else:
        exif(args)
