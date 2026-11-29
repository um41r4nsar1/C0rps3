# C0rps3 — Usage Examples

Practical examples for running **C0rps3** in both **Interactive REPL** mode and **One-Shot CLI** mode.

---

## 1. Launching C0rps3

### Interactive REPL
```bash
python main.py
```
Inside the REPL:
- Press `Tab` to autocomplete commands, subcommands, and file paths (`exif`, `hash`).
- Use `↑` / `↓` to navigate persistent command history (`.c0rps3_history`).
- Run `help` (or `?`) to display the categorized command menu.

### One-Shot CLI
```bash
python main.py --version
python main.py --help
python main.py dns example.com
python main.py shodan internetdb 8.8.8.8
```

---

## 2. Managing Targets, Keys & Sessions

Check configured API keys or reload `.env` without restarting:
```text
C0rps3> keys
C0rps3> keys reload
```

Set an active target, run commands, review recorded findings, and export a dossier:
```text
C0rps3> target example.com
C0rps3> dns example.com
C0rps3> ssl example.com
C0rps3> headers example.com
C0rps3> session
C0rps3> export html
C0rps3> export md reports/example_audit.md
C0rps3> export json reports/example_audit.json
```

Reset the current session or clear the active target:
```text
C0rps3> target clear
C0rps3> session clear
```

---

## 3. Network & Infrastructure Recon

### DNS & Reverse PTR
```text
C0rps3> dns example.com
C0rps3> dns 8.8.8.8
```
Queries `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, `_dmarc`, checks `SPF`, or runs reverse `PTR` for an IP.

### WHOIS / RDAP & Geolocation
```text
C0rps3> whois example.com
C0rps3> whois 1.1.1.1
C0rps3> whois 2606:4700:4700::1111
C0rps3> geo 8.8.8.8
C0rps3> geo example.com
```

### Subdomains & TLS/SSL Inspection
```text
C0rps3> subdomains example.com
C0rps3> ssl example.com
C0rps3> ssl example.com:8443
```

### Shodan (Free InternetDB & Keyed API)
```text
# Free — no API key required
C0rps3> shodan internetdb 8.8.8.8

# Requires SHODAN_API_KEY in .env
C0rps3> shodan info
C0rps3> shodan host 8.8.8.8
C0rps3> shodan search "nginx country:US"
```

---

## 4. Identity, Email & Social Recon

### Username Enumeration (28 Platforms)
```text
# Show confirmed matches + summary counts
C0rps3> user octocat

# Display all 28 checked platforms
C0rps3> user octocat --all
```

### Email Intelligence & Connected-Account Enumeration
```text
# Full email profile: MX/SPF/DMARC, disposable check, Gravatar, connected accounts, HIBP (if key set)
C0rps3> email alice@example.com

# Include all checked services in the connected-accounts table
C0rps3> email alice@example.com --all

# Skip connected-account enumeration (DNS/Gravatar/HIBP only)
C0rps3> email alice@example.com --no-enum

# Dedicated connected-account scan across 13 public services
C0rps3> emailenum alice@example.com
C0rps3> emailenum alice@example.com --all
```

### Phone Forensics
```text
C0rps3> phone +14155552671
```

### GitHub, Reddit, Twitter/X & Reverse Geocoding
```text
C0rps3> github torvalds
C0rps3> reddit spez
C0rps3> twitter jack          # Requires TWITTER_BEARER in .env
C0rps3> reverse 37.7749,-122.4194
C0rps3> geo reverse 37.7749, -122.4194
```

---

## 5. Web Reconnaissance & Threat Intel

```text
# HTTP headers + 6-point security header score (scheme auto-defaults to https://)
C0rps3> headers example.com

# Extract title, meta/OG tags, links, emails, social URLs, robots.txt & security.txt
C0rps3> scrape https://example.com

# Fingerprint web server, CDN/WAF, CMS & frameworks
C0rps3> tech example.com

# Check Wayback Machine snapshots & archived URLs
C0rps3> wayback example.com

# Search public pastes (psbdmp.ws)
C0rps3> paste example.com
```

---

## 6. Media & File Forensics

```text
# Extract EXIF tags, compute file hashes, and decode GPS DMS coordinates to map links
C0rps3> exif ./samples/photo.jpg

# Hash a local file (MD5/SHA-1/SHA-256/SHA-512 + magic type + MalwareBazaar/VT check)
C0rps3> hash ./samples/document.pdf

# Identify a hash string and check MalwareBazaar (and VirusTotal if VT_API_KEY is set)
C0rps3> hash d41d8cd98f00b204e9800998ecf8427e
```

---

## 7. Deep Recon Pipelines (`deep`)

Auto-detect target type (`ip`, `domain`, `url`, `email`, `phone`, or `user`):
```text
C0rps3> deep auto 8.8.8.8
C0rps3> deep example.com
C0rps3> deep https://example.com
C0rps3> deep alice@example.com
C0rps3> deep +14155552671
C0rps3> deep octocat
```

Or specify the target type explicitly:
```text
C0rps3> deep ip 1.1.1.1
C0rps3> deep domain example.com
C0rps3> deep url https://example.com
C0rps3> deep user octocat
C0rps3> deep email alice@example.com
C0rps3> deep phone +14155552671
```

Then export the aggregated findings:
```text
C0rps3> export html
```
