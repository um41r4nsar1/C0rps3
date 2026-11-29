# C0rps3 — The Intelligence Tool

An interactive, modular OSINT (Open-Source Intelligence) toolkit and terminal GUI built with Python, **Rich**, and **prompt_toolkit**.

C0rps3 combines passive network reconnaissance, identity & email enumeration, web fingerprinting, media/file forensics, and automated deep-recon pipelines into an interactive REPL (with history, tab completion, and live session tracking) as well as a one-shot CLI.

---

## Features

- **Rich Terminal GUI & Interactive REPL**
  - Startup dashboard displaying session status, active target, findings count, and API key readiness.
  - Persistent command history (`.c0rps3_history`), history autosuggestions, nested `Tab` autocompletion (including file paths for `exif` / `hash`), and a live bottom status bar.
  - Automatic fallback to standard `input()` when running non-interactively, plus one-shot CLI execution (`python main.py <command> ...`).
- **Session Tracking & Dossier Export**
  - Every lookup automatically records structured findings in the active investigation session.
  - Export complete investigation dossiers to **JSON**, **Markdown**, or a styled **HTML** report (`reports/`).
- **Free-First OSINT Coverage + Optional API Enrichment**
  - Most modules work out of the box with zero API keys (DNS/RDAP/crt.sh/TLS, Shodan InternetDB, concurrent 28-site username scan, 13-service email account enumeration, GitHub/Reddit OSINT, Wayback Machine, MalwareBazaar, EXIF + GPS decoding).
  - Optional keys in `.env` unlock Shodan host/search, HaveIBeenPwned breach history, Twitter/X API v2, and VirusTotal file hash lookups.

---

## What's New: v1.0.0 vs v2.0.0

| Area | Old Version (`v1.0.0`) | New Version (`v2.0.0`) |
| --- | --- | --- |
| **Terminal UI & REPL** | Plain `input()` prompt with raw `colorama` text/tables; no command history or autocompletion; interactive REPL only | **Rich** + **prompt_toolkit** terminal GUI with startup status dashboard, persistent `.c0rps3_history`, `Tab` autocompletion (commands, subcommands & file paths), live bottom toolbar, spinners/progress bars, and one-shot CLI mode |
| **Session & Export** | Print-only console output; no session tracking or file export | Automatic session finding recorder (`target`, `session`) with **JSON**, **Markdown**, and styled **HTML** dossier exports (`export`) |
| **Config & Keys** | `.env` loaded once at startup; placeholder strings treated as configured keys | Placeholder filtering, `keys [reload]` command to inspect readiness or reload `.env` live, plus optional `VT_API_KEY` support |
| **Network & Shodan** | `dns` (`A/AAAA/MX/NS/TXT`, affected by `dns` name shadowing bug), IPv4-only `whois`, basic `geo`, Shodan `host`/`search` requiring `SHODAN_API_KEY` | Fixed `dns` shadowing bug; added `CNAME/SOA/CAA/DMARC`, SPF check, & reverse `PTR`; IPv4 + IPv6 RDAP/WHOIS; domain-resolving `geo` with proxy/VPN/hosting flags; new `subdomains` (`crt.sh`) & `ssl` inspector; free `shodan internetdb` (no key) & `shodan info` |
| **People & Email** | Sequential 10-site `user` lookup; `email` only worked with `HIBP_API_KEY`; basic `phone` info | Concurrent 28-site `user` scan (`--all` + progress bar); `email` runs MX/SPF/DMARC, disposable check, Gravatar & GitHub without keys (+ HIBP if set); new `emailenum` scanning 13 services for connected accounts; `phone` adds national/RFC3966 formats & timezones |
| **Social & Geo** | `twitter` (bearer key) and `reverse` geocoding | Added free `github` (profile, repos & public commit emails) and `reddit` lookups; enriched `reverse` address breakdown + map link |
| **Web & Media** | `headers` & `scrape` required `http(s)://` prefix; raw `exif` tags only; `paste` | Auto-normalizes URLs; `headers` adds 6-point security audit; `scrape` extracts emails/social links/`robots.txt`/`security.txt`; new `tech` fingerprinting & `wayback` archive lookup; `exif` decodes GPS DMS to decimal + map links & file hashes; new `hash` (MD5/SHA-1/SHA-256/SHA-512, magic type, MalwareBazaar & optional VT) |
| **Deep Recon & Tests** | Typed `deep` (`ip`, `domain`, `user`, `email`, `phone`) only; no test suite | Added `deep auto <target>` auto-classification & `deep url`, integrated new free modules, and added a `unittest` suite (`tests/test_c0rps3.py`) |
| **Kali Linux Launcher** | Launched manually via `python main.py` from repo folder | Added `corpse.c` launcher & installer registering the global `corpse` command and **Applications → 01 - Information Gathering → C0rps3** menu entry |

---

## Project Structure

```text
C0rps3/
├── main.py                # REPL & one-shot CLI entrypoint
├── corpse.c               # Kali Linux 'corpse' CLI launcher & .desktop menu installer
├── requirements.txt       # Python dependencies
├── .env.example           # Optional API key template
├── example.md             # Practical REPL & CLI usage examples
├── osint/
│   ├── config.py          # .env loader & API key status
│   ├── network.py         # DNS, WHOIS/RDAP, IP geo, crt.sh subdomains, TLS/SSL
│   ├── shodan_recon.py    # Shodan InternetDB (free) & Shodan API host/search/info
│   ├── people.py          # Username scan, email intelligence, phone forensics
│   ├── email_enum.py      # Concurrent connected-account enumeration for emails
│   ├── social.py          # GitHub, Reddit, Twitter/X, reverse geocoding
│   ├── web.py             # HTTP security header audit, scraping/IOCs, tech, Wayback, paste
│   ├── media.py           # EXIF/GPS decoder, file hashing, MalwareBazaar & VT
│   └── deep.py            # Auto-classified & typed deep recon pipelines
├── utils/
│   ├── output.py          # Rich theme, tables, panels, trees, spinners, progress bars
│   ├── tui.py             # Dashboard banner, categorized help, prompt_toolkit setup
│   └── session.py         # Investigation session manager & JSON/MD/HTML exporters
└── tests/
    └── test_c0rps3.py     # Unit & CLI smoke tests
```

---

## Installation

1. **Clone or open the repository** and create a virtual environment (Python 3.10+ recommended):

```bash
python -m venv .venv
```

2. **Activate the virtual environment**:

- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  ```
- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  ```

3. **Install dependencies:**

```bash
pip install -r requirements.txt
```

4. **Configure optional API keys (optional):**

```bash
cp .env.example .env
```

Edit `.env` to add any optional keys:

| Variable | Purpose | Free Alternative Built In? |
| --- | --- | --- |
| `SHODAN_API_KEY` | `shodan host`, `shodan search`, `shodan info` | Yes — `shodan internetdb <ip>` requires no key |
| `HIBP_API_KEY` | HaveIBeenPwned breach lookup in `email` | Yes — DNS/Gravatar/GitHub/`emailenum` require no key |
| `TWITTER_BEARER` | `twitter <handle>` (X API v2) | — |
| `VT_API_KEY` | VirusTotal enrichment in `hash` | Yes — MalwareBazaar (`abuse.ch`) requires no key |

You can check key status or reload `.env` inside the REPL anytime with `keys` or `keys reload`.

### Kali Linux Menu & `corpse` Command Setup (`corpse.c`)

Compile and install the C launcher to register the global `corpse` CLI command and add **C0rps3** under **Applications → 01 - Information Gathering** in Kali's menu:

```bash
gcc -O2 -Wall -Wextra -o corpse corpse.c

# System-wide install (/usr/local/bin/corpse + /usr/share/applications/corpse.desktop)
sudo ./corpse --install

# Or user-local install without root (~/.local/bin/corpse + ~/.local/share/applications/corpse.desktop)
./corpse --install-user
```

Once installed, run from any directory:
```bash
corpse
corpse dns example.com
```

To uninstall:
```bash
sudo ./corpse --uninstall        # or: ./corpse --uninstall-user
```

---

## Usage

### Interactive Mode

```bash
python main.py
```

### One-Shot CLI Mode

```bash
python main.py --help
python main.py --version
python main.py dns example.com
python main.py deep auto 8.8.8.8
python main.py emailenum alice@example.com --all
```

For full walkthroughs and command recipes, see [example.md](example.md).

---

## Command Reference

### Core & Dossier
| Command | Description |
| --- | --- |
| `help` / `?` | Display categorized command reference |
| `about` | Show version, UI engine, and session metadata |
| `keys [reload]` | Check API key readiness or reload `.env` |
| `target [val\|clear]` | View, set, or clear the active investigation target |
| `session [clear]` | View recorded findings or reset the current session |
| `export <json\|md\|html> [path]` | Export session findings to JSON, Markdown, or HTML |
| `clear` / `cls` | Clear terminal and redraw dashboard |
| `exit` / `quit` / `q` | Exit C0rps3 |

### Network & Infrastructure
| Command | Description |
| --- | --- |
| `dns <domain\|ip>` | Query `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, `_dmarc`, SPF, or reverse `PTR` |
| `whois <domain\|ip>` | Domain RDAP or IPv4/IPv6 WHOIS & ASN lookup |
| `geo <ip\|domain>` | Geolocation, ASN, reverse DNS, and proxy/VPN/hosting flags |
| `subdomains <domain>` | Passive subdomain discovery via Certificate Transparency (`crt.sh`) |
| `ssl <domain[:port]>` | Live TLS/SSL certificate, cipher, SANs, and expiry countdown |
| `shodan internetdb <ip>` | Free Shodan ports, hostnames, tags, CPEs, and CVEs (no key needed) |
| `shodan host <ip>` | Detailed Shodan host banners and CVEs (`SHODAN_API_KEY`) |
| `shodan search <query>` | Search Shodan index (`SHODAN_API_KEY`) |
| `shodan info` | View Shodan API plan and remaining credits |

### Identity & Social
| Command | Description |
| --- | --- |
| `user <username> [--all]` | Concurrent username enumeration across 28 platforms |
| `email <addr> [--all] [--no-enum]` | Email syntax, MX/SPF/DMARC, disposable check, Gravatar, connected accounts, and HIBP |
| `emailenum <addr> [--all]` | Concurrent connected-account enumeration across 13 public services (GitHub, Gravatar, Twitter/X, WordPress.com, Spotify, Snapchat, Chess.com, Duolingo, LastPass, ProtonMail PGP, OpenPGP, Ubuntu Keyserver) |
| `phone <number>` | E.164/international/national/RFC3966 formatting, country, carrier, line type, and timezones |
| `github <username>` | Public GitHub profile, repositories, and non-noreply commit emails |
| `reddit <username>` | Public Reddit profile, karma, and metadata |
| `twitter <handle>` | Twitter/X v2 user lookup (`TWITTER_BEARER`) |

### Web, Media & Aggregation
| Command | Description |
| --- | --- |
| `headers <url>` | HTTP response headers + 6-point security header audit (`HSTS`, `CSP`, `XFO`, `XCTO`, `Referrer-Policy`, `Permissions-Policy`) |
| `scrape <url>` | Page title, meta/OG tags, links, emails, social URLs, scripts, forms, `robots.txt`, and `security.txt` |
| `tech <url>` | Fingerprint web server, CDN/WAF, CMS, and frontend/backend frameworks |
| `wayback <url\|domain>` | Internet Archive Wayback Machine snapshots & CDX archived URLs |
| `paste <query>` | Public paste search via `psbdmp.ws` |
| `exif <image_path>` | File hashes, magic type, EXIF metadata, and GPS DMS-to-decimal decoding with map links |
| `hash <file\|hash>` | Compute MD5/SHA-1/SHA-256/SHA-512, detect file magic, and query MalwareBazaar (+ VirusTotal if configured) |
| `reverse <lat,lon>` | Reverse geocode coordinates to a structured address and OSM link (also `geo reverse <lat,lon>`) |
| `deep [type] <target>` | Run a full recon pipeline (`auto`, `ip`, `domain`, `user`, `email`, `phone`, `url`) |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Disclaimer

This tool is intended strictly for authorized security assessments, threat intelligence, and educational OSINT research on public data sources. Always ensure you have proper authorization and comply with applicable laws and service terms.
