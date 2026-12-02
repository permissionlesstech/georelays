import asyncio
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from filter_bitchat_relays import BitChatRelayFilter
from nostr_net import (
    AsyncDNSResolver,
    is_global_ip,
    is_valid_public_dns_hostname,
    normalize_strict_relay_url,
    sanitize_log_text,
)
from nostr_relay_discovery import NostrRelayDiscovery
from relays_geo_lookup import is_safe_relay_input, resolve_and_locate
from scripts.validate_relay_csv import CSVValidationError, validate_csv_bytes


class StrictRelayUrlValidationTests(unittest.TestCase):
    def test_accepts_valid_public_dns_relays(self):
        self.assertEqual(
            normalize_strict_relay_url("wss://NOS.LOL:443/"),
            "wss://nos.lol",
        )
        self.assertEqual(
            normalize_strict_relay_url("wss://relay.example.com:8443"),
            "wss://relay.example.com:8443",
        )
        self.assertEqual(
            normalize_strict_relay_url("nos.lol", allow_schemeless=True),
            "wss://nos.lol",
        )
        self.assertEqual(
            normalize_strict_relay_url("relay.example.com:8443", allow_schemeless=True),
            "wss://relay.example.com:8443",
        )

    def test_rejects_injection_metacharacters_and_control_chars(self):
        bad_inputs = [
            "wss://relay.example.com/$(id)",
            "wss://relay.example.com/;echo",
            "wss://relay.example.com/a|b",
            "wss://relay.example.com/'quoted'",
            'wss://relay.example.com/"quoted"',
            "wss://relay.example.com/`cmd`",
            "wss://relay.example.com/path?a=1&b=2",
            "wss://relay.example.com/#frag",
            "wss://user:pass@relay.example.com",
            "wss://relay.example.com\x00evil",
            "wss://relay.example.com\nevil",
            "wss://relay.example.com\x1b[31m",
            "wss://relay.example.com\u202eevil",
            "wss://<script>.example.com",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                self.assertEqual(normalize_strict_relay_url(bad), "")

    def test_rejects_leading_hyphens_malformed_labels_raw_ips_and_bad_ports(self):
        bad_inputs = [
            "wss://-leading-hyphen.example.com",
            "wss://--option-flag.example.com",
            "wss://trailing-hyphen-.example.com",
            "wss://..dots..example.com",
            "wss://relay.example.com.",
            "wss://" + ("a" * 64) + ".example.com",
            "wss://" + ".".join(["a" * 50] * 6) + ".com",
            "wss://singlelabel",
            "wss://localhost",
            "wss://relay.local",
            "wss://relay.internal",
            "wss://abcdef.onion",
            # Raw IP literals are rejected for BitChat iOS parity
            "wss://203.0.113.5",
            "wss://1.1.1.1",
            "wss://127.0.0.1",
            "wss://169.254.169.254",
            "wss://[::1]",
            # Invalid ports & schemes
            "wss://relay.example.com:0",
            "wss://relay.example.com:65536",
            "wss://relay.example.com:999999",
            "ws://relay.example.com",
            "https://relay.example.com",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                self.assertEqual(normalize_strict_relay_url(bad), "")

    def test_load_existing_results_rejects_malformed_and_injected_entries(self):
        async def run_test():
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "existing.json"
                path.write_text(
                    json.dumps(
                        {
                            "functioning_relays": [
                                "wss://nos.lol:443",
                                "wss://relay.example.com/$(cmd);id",
                                "wss://evil;bar",
                                "wss://-flag.example.com",
                                "wss://169.254.169.254",
                                "wss://127.0.0.1:8080",
                                "wss://203.0.113.5",
                                "ws://relay.example.com",
                                "wss://relay.example.com:99999",
                            ]
                        }
                    )
                )
                disc = NostrRelayDiscovery("wss://relay.damus.io", output_file=str(path))
                loaded = await disc.load_existing_results()
                self.assertTrue(loaded)
                self.assertEqual([url for url, _ in disc.to_visit], ["wss://nos.lol"])

        asyncio.run(run_test())

    def test_sanitize_log_text_strips_ansi_and_control_characters(self):
        dirty = "NOTICE\x1b[31m\r\nforged-line\u202e\x00"
        cleaned = sanitize_log_text(dirty)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\u202e", cleaned)


class DnsRebindingSsrfTests(unittest.TestCase):
    def test_is_global_ip_rejects_private_loopback_metadata_and_mapped_v6(self):
        self.assertTrue(is_global_ip("1.1.1.1"))
        self.assertTrue(is_global_ip("2606:4700:4700::1111"))
        for non_global in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ]:
            with self.subTest(ip=non_global):
                self.assertFalse(is_global_ip(non_global))

    def test_dns_resolver_blocks_dns_rebinding_to_private_and_metadata_ips(self):
        async def run_test():
            resolver = AsyncDNSResolver(allow_private_ips=False)

            async def fake_getaddrinfo(host, port, *, family=0, type=0):
                if host == "imds-rebind.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
                if host == "loopback-rebind.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
                if host == "mixed.example.com":
                    return [
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                    ]
                if host == "public.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
                raise socket.gaierror(socket.EAI_NONAME, "not found")

            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_getaddrinfo):
                self.assertEqual(await resolver.resolve("imds-rebind.example.com", 443), [])
                self.assertEqual(await resolver.resolve("loopback-rebind.example.com", 443), [])
                # Mixed private + public records are rejected wholesale so downstream
                # mobile clients cannot be directed at loopback/LAN addresses.
                self.assertEqual(await resolver.resolve("mixed.example.com", 443), [])
                self.assertEqual(
                    await resolver.resolve("public.example.com", 443),
                    ["93.184.216.34"],
                )

        asyncio.run(run_test())

    def test_filter_rejects_invalid_and_private_urls_by_default(self):
        async def run_test():
            flt = BitChatRelayFilter(concurrency=4, timeout=2.0)
            ok, reason = await flt.check_relay("ws://127.0.0.1:8080")
            self.assertFalse(ok)
            self.assertEqual(reason, "invalid_url")

            ok2, reason2 = await flt.check_relay("wss://-flag.example.com")
            self.assertFalse(ok2)
            self.assertEqual(reason2, "invalid_url")

        asyncio.run(run_test())


class DownstreamSinkHardeningTests(unittest.TestCase):
    def test_geo_lookup_rejects_xss_formula_and_strict_public_violations(self):
        # Always rejected even without strict_public
        for bad in [
            "=CMD|' /C calc'!A0",
            "+1+1",
            "-flag.example.com",
            "@SUM(1,1)",
            "relay.example.com/<script>alert(1)</script>",
            "relay.example.com/${alert(1)}",
            "relay.example.com/`backtick`",
            'relay.example.com/"quote"',
            "relay.example.com:99999",
            "relay.example.com\x00",
        ]:
            with self.subTest(bad=bad):
                self.assertFalse(is_safe_relay_input(bad, strict_public=False))
                self.assertFalse(is_safe_relay_input(bad, strict_public=True))

        # Allowed in permissive mode (for existing localhost tests), blocked in strict_public
        self.assertTrue(is_safe_relay_input("127.0.0.1:443/only", strict_public=False))
        self.assertFalse(is_safe_relay_input("127.0.0.1:443/only", strict_public=True))
        self.assertFalse(is_safe_relay_input("203.0.113.5", strict_public=True))
        self.assertFalse(is_safe_relay_input("ws://relay.example.com", strict_public=True))
        self.assertTrue(is_safe_relay_input("relay.example.com", strict_public=True))
        self.assertTrue(is_safe_relay_input("relay.example.com:8443", strict_public=True))

    def test_geo_lookup_strict_public_blocks_dns_rebinding(self):
        class _FakeGeoDB:
            def lookup(self, ip):
                return ("37.7749", "-122.4194")

        async def run_test():
            async def fake_getaddrinfo(host, port, *, family=0):
                if host == "rebind.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
                if host == "mixed.example.com":
                    return [
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                    ]
                if host == "good.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
                raise socket.gaierror(socket.EAI_NONAME, "not found")

            db = _FakeGeoDB()
            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_getaddrinfo):
                self.assertIsNone(
                    await resolve_and_locate(
                        "rebind.example.com", "rebind.example.com", db, strict_public=True
                    )
                )
                self.assertIsNone(
                    await resolve_and_locate(
                        "mixed.example.com", "mixed.example.com", db, strict_public=True
                    )
                )
                self.assertEqual(
                    await resolve_and_locate(
                        "good.example.com", "good.example.com", db, strict_public=True
                    ),
                    ("good.example.com", "37.7749", "-122.4194"),
                )

        asyncio.run(run_test())

    def test_map_popup_escapes_html_and_js_template_literals(self):
        # Load escape_popup_text without requiring optional folium in minimal envs
        import ast

        src = Path(__file__).resolve().parents[1] / "scripts" / "generate_relay_map.py"
        tree = ast.parse(src.read_text(encoding="utf-8"))
        func_node = next(
            n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "escape_popup_text"
        )
        ns = {}
        exec(compile(ast.Module(body=[func_node], type_ignores=[]), str(src), "exec"), {"html": __import__("html"), "unicodedata": __import__("unicodedata")}, ns)
        escape_popup_text = ns["escape_popup_text"]

        escaped = escape_popup_text('<img src=x>`${alert(1)}`"&\'\x00')
        self.assertNotIn("<", escaped)
        self.assertNotIn(">", escaped)
        self.assertNotIn("`", escaped)
        self.assertNotIn("$", escaped)
        self.assertNotIn("\x00", escaped)
        self.assertIn("&lt;img", escaped)
        self.assertIn("&#96;", escaped)
        self.assertIn("&#36;", escaped)

    def test_validate_relay_csv_accepts_repo_csv_and_rejects_bad_datasets(self):
        repo_csv = Path(__file__).resolve().parents[1] / "nostr_relays.csv"
        summary = validate_csv_bytes(repo_csv.read_bytes(), baseline=repo_csv.read_bytes())
        self.assertGreaterEqual(summary.unique_relays, 50)

        def _make_csv(rows):
            lines = ["Relay URL,Latitude,Longitude"] + [
                f"{u},{lat},{lon}" for u, lat, lon in rows
            ]
            return ("\n".join(lines) + "\n").encode("utf-8")

        good_rows = [(f"r{i}.example.com", 10.0, 20.0) for i in range(60)]
        good_bytes = _make_csv(good_rows)
        self.assertEqual(validate_csv_bytes(good_bytes).unique_relays, 60)

        # Raw IP literal rejected (BitChat iOS all-or-nothing parity)
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("203.0.113.5", 10.0, 20.0)]))

        # Scheme or path in CSV column 0 rejected (must remain bare host[:port])
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("wss://ok.example.com", 10.0, 20.0)]))
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("ok.example.com/path", 10.0, 20.0)]))

        # Leading hyphen / formula rejected
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("-bad.example.com", 10.0, 20.0)]))

        # NaN / out-of-range coordinates rejected
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("ok.example.com", "NaN", 20.0)]))
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("ok.example.com", 95.0, 20.0)]))

        # Conflicting duplicate coordinates rejected
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(_make_csv(good_rows + [("r0.example.com", 11.0, 20.0)]))

        # Quoted CSV rejected
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(b'Relay URL,Latitude,Longitude\n"r0.example.com",10,20\n', min_unique_relays=1)

        # UTF-8 BOM rejected
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(b"\xef\xbb\xbf" + good_bytes)

        # Truncated / collapsed dataset vs baseline rejected
        collapsed = _make_csv(good_rows[:20])
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(collapsed, baseline=good_bytes, min_unique_relays=1)

        # Hostile total-replacement set (same size, 0% overlap) rejected
        replaced = _make_csv([(f"evil{i}.attacker.com", 10.0, 20.0) for i in range(60)])
        with self.assertRaises(CSVValidationError):
            validate_csv_bytes(replaced, baseline=good_bytes)


if __name__ == "__main__":
    unittest.main()
