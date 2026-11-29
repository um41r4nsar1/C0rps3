"""Unit and integration smoke tests for C0rps3."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from rich.console import Console

import main as app_main
from osint import config, deep, email_enum, media, network, people, shodan_recon, web
from utils import output
from utils.session import SessionManager


class TestC0rps3(unittest.TestCase):
    def setUp(self) -> None:
        output.set_console(Console(force_terminal=False, width=120, quiet=True))

    def test_config_placeholders_filtered(self) -> None:
        with patch.dict(os.environ, {"SHODAN_API_KEY": "YOUR-API-KEY", "HIBP_API_KEY": "real_key_123"}):
            self.assertIsNone(config.get_shodan_key())
            self.assertEqual(config.get_hibp_key(), "real_key_123")
            status = config.get_key_status()
            self.assertFalse(status["Shodan"][1])
            self.assertTrue(status["HIBP"][1])

    def test_session_record_and_exports(self) -> None:
        sm = SessionManager()
        sm.record("network", "dns", "example.com", {"A": ["93.184.216.34"]}, "1 record")
        self.assertEqual(sm.active_target, "example.com")
        self.assertEqual(sm.stats()["finding_count"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            j_path = sm.export_json(Path(tmp) / "out.json")
            m_path = sm.export_markdown(Path(tmp) / "out.md")
            h_path = sm.export_html(Path(tmp) / "out.html")

            payload = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["total_findings"], 1)
            self.assertIn("example.com", m_path.read_text(encoding="utf-8"))
            self.assertIn("C0rps3 // Intelligence Dossier", h_path.read_text(encoding="utf-8"))

    def test_deep_detect_target_type(self) -> None:
        self.assertEqual(deep.detect_target_type("8.8.8.8"), "ip")
        self.assertEqual(deep.detect_target_type("2001:4860:4860::8888"), "ip")
        self.assertEqual(deep.detect_target_type("https://example.com/login"), "url")
        self.assertEqual(deep.detect_target_type("alice@example.com"), "email")
        self.assertEqual(deep.detect_target_type("+14155551234"), "phone")
        self.assertEqual(deep.detect_target_type("example.com"), "domain")
        self.assertEqual(deep.detect_target_type("octocat"), "user")

    def test_network_is_ip_and_rdap(self) -> None:
        self.assertTrue(network._is_ip("1.1.1.1"))
        self.assertTrue(network._is_ip("::1"))
        self.assertFalse(network._is_ip("example.com"))

        rdap = network._flatten_rdap({
            "handle": "DOM-1",
            "ldhName": "EXAMPLE.COM",
            "status": ["active"],
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                {"eventAction": "last update", "eventDate": "2025-01-01T00:00:00Z"},
            ],
            "entities": [
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Acme Registrar"]]]}
            ],
            "nameservers": [{"ldhName": "ns1.example.com"}],
        })
        self.assertEqual(rdap["registrationDate"], "2020-01-01T00:00:00Z")
        self.assertEqual(rdap["expirationDate"], "2030-01-01T00:00:00Z")
        self.assertEqual(rdap["lastChangedDate"], "2025-01-01T00:00:00Z")
        self.assertEqual(rdap["entities"], ["Acme Registrar (registrar)"])
        self.assertEqual(rdap["nameservers"], ["ns1.example.com"])

    def test_network_dns_no_shadowing_bug(self) -> None:
        fake_ans = [SimpleNamespace(to_text=lambda: "93.184.216.34")]
        with patch("dns.resolver.resolve", return_value=fake_ans):
            res = network.dns_lookup(["example.com"])
        self.assertIsNotNone(res)
        self.assertIn("A", res["records"])

    def test_media_gps_and_hash(self) -> None:
        ratio = lambda n, d: SimpleNamespace(num=n, den=d)
        lat_tag = SimpleNamespace(values=[ratio(37, 1), ratio(46, 1), ratio(2964, 100)])
        dec = media._dms_to_decimal(lat_tag, "S")
        self.assertIsNotNone(dec)
        self.assertAlmostEqual(dec, -37.7749, places=3)

        self.assertEqual(media._identify_hash_type("d41d8cd98f00b204e9800998ecf8427e"), ["MD5", "NTLM"])
        self.assertEqual(media._identify_hash_type("a" * 64), ["SHA-256"])
        self.assertEqual(media._identify_hash_type("not_a_hash"), [])

        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"%PDF-1.7 test content")
            tmp_path = Path(tf.name)
        try:
            self.assertEqual(media._detect_magic(tmp_path), "PDF document")
            hashes = media._file_hashes(tmp_path)
            self.assertEqual(len(hashes["sha256"]), 64)
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_web_normalize_and_tech(self) -> None:
        self.assertEqual(web._normalize_url("example.com"), "https://example.com")
        self.assertEqual(web._normalize_url("http://example.com"), "http://example.com")

        fake_resp = MagicMock()
        fake_resp.url = "https://example.com"
        fake_resp.status_code = 200
        fake_resp.reason = "OK"
        fake_resp.encoding = "utf-8"
        fake_resp.headers = {
            "Server": "cloudflare",
            "CF-Ray": "abc123",
            "Strict-Transport-Security": "max-age=31536000",
        }
        fake_resp.cookies = []
        fake_resp.text = "<html><head><meta name='generator' content='Next.js'></head><body>/_next/static</body></html>"

        with patch("requests.get", return_value=fake_resp):
            hdr_res = web.headers(["example.com"])
            tech_res = web.tech(["example.com"])
        self.assertEqual(hdr_res["security_score"], "1/6")
        names = [d["name"] for d in tech_res["detected"]]
        self.assertIn("Cloudflare", names)
        self.assertIn("Next.js", names)

    def test_people_phone_and_shodan_internetdb(self) -> None:
        p_res = people.phone(["+14155552671"])
        self.assertIsNotNone(p_res)
        self.assertTrue(p_res["valid"])
        self.assertEqual(p_res["e164"], "+14155552671")

        fake_idb = MagicMock()
        fake_idb.status_code = 200
        fake_idb.json.return_value = {
            "ip": "8.8.8.8",
            "ports": [53, 443],
            "hostnames": ["dns.google"],
            "tags": [],
            "cpes": [],
            "vulns": [],
        }
        with patch("requests.get", return_value=fake_idb):
            idb_res = shodan_recon.internetdb(["8.8.8.8"])
        self.assertEqual(idb_res["ports"], [53, 443])

    def test_email_enum_checks_and_dispatch(self) -> None:
        self.assertIsNone(email_enum.enumerate_accounts("not-an-email"))

        def fake_get(url, **kwargs):
            resp = MagicMock()
            if "api.github.com/search/users" in url:
                resp.status_code = 200
                resp.json.return_value = {"items": [{"login": "alice", "html_url": "https://github.com/alice"}]}
            elif "api.github.com/search/commits" in url:
                resp.status_code = 200
                resp.json.return_value = {"total_count": 2, "items": [{"author": {"login": "alice"}}]}
            elif "api.twitter.com" in url:
                resp.status_code = 200
                resp.json.return_value = {"taken": True}
            elif "wordpress.com" in url:
                resp.status_code = 403
                resp.text = '{"error":"email_login_not_allowed"}'
            elif "spotify.com" in url:
                resp.status_code = 200
                resp.json.return_value = {"status": 20, "errors": {"email": "already registered"}}
            elif "duolingo.com" in url:
                resp.status_code = 200
                resp.json.return_value = {"users": [{"username": "alice_duo"}]}
            elif "api.protonmail.ch" in url or "keyserver.ubuntu.com" in url:
                resp.status_code = 200
                resp.text = "info:1:1\npub:ABCDEF1234567890:1:4096:1700000000::\nuid:Alice <alice@example.com>"
            elif "keys.openpgp.org" in url:
                resp.status_code = 200
                resp.text = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
            else:
                resp.status_code = 404
                resp.text = ""
            return resp

        def fake_post(url, **kwargs):
            resp = MagicMock()
            if "snapchat.com" in url:
                resp.status_code = 200
                resp.text = '{"account_type":"bitmoji"}'
            elif "chess.com" in url:
                resp.status_code = 226
                resp.json.return_value = {"isEmailAvailable": False, "reason": "Email In Use"}
            elif "lastpass.com" in url:
                resp.status_code = 200
                resp.text = "no"
            else:
                resp.status_code = 404
                resp.text = ""
            return resp

        def fake_head(url, **kwargs):
            resp = MagicMock()
            resp.status_code = 404
            return resp

        with patch("requests.get", side_effect=fake_get), \
             patch("requests.post", side_effect=fake_post), \
             patch("requests.head", side_effect=fake_head):
            res = email_enum.enumerate_accounts("alice@example.com")

        self.assertIsNotNone(res)
        self.assertEqual(res["checked"], len(email_enum.EMAIL_ACCOUNT_CHECKS))
        self.assertEqual(res["found_count"], 12)
        services = {item["service"] for item in res["connected"]}
        self.assertIn("GitHub (Profile)", services)
        self.assertIn("Twitter / X", services)
        self.assertIn("Spotify", services)
        self.assertIn("LastPass", services)
        self.assertIn("ProtonMail PGP", services)

    def test_main_commands_and_cli(self) -> None:
        cmds = app_main._build_commands()
        for expected in ("help", "keys", "target", "session", "export", "dns", "whois", "geo",
                         "subdomains", "ssl", "shodan", "user", "email", "emailenum", "phone", "exif",
                         "hash", "headers", "scrape", "tech", "wayback", "paste", "github",
                         "reddit", "twitter", "reverse", "deep"):
            self.assertIn(expected, cmds)

        app_main.main(["--help"])
        app_main.main(["--version"])


if __name__ == "__main__":
    unittest.main()
