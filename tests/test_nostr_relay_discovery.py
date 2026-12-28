import asyncio
import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from embit import ec

from nostr_relay_discovery import NostrRelayDiscovery
from relays_geo_lookup import canonical_relay_url


class FakeWebSocket:
    def __init__(self, messages):
        self.messages = iter(messages)
        self.sent = []

    async def recv(self):
        return next(self.messages)

    async def send(self, message):
        self.sent.append(json.loads(message))


class Nip42Tests(unittest.TestCase):
    def setUp(self):
        self.discovery = NostrRelayDiscovery(
            "wss://relay.example.com",
            private_key="01".zfill(64),
        )

    def test_build_auth_event_is_valid_schnorr_event(self):
        with patch("nostr_relay_discovery.time.time", return_value=1_700_000_000):
            event = self.discovery.build_auth_event(
                "wss://relay.example.com", "challenge"
            )

        serialized = json.dumps(
            [
                0,
                event["pubkey"],
                event["created_at"],
                event["kind"],
                event["tags"],
                event["content"],
            ],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        event_id = hashlib.sha256(serialized).digest()

        self.assertEqual(event["id"], event_id.hex())
        self.assertTrue(
            ec.PublicKey.from_xonly(bytes.fromhex(event["pubkey"])).schnorr_verify(
                ec.SchnorrSig.parse(bytes.fromhex(event["sig"])), event_id
            )
        )

    def test_receive_with_auth_returns_subscription_response(self):
        async def run_test():
            auth_event = self.discovery.build_auth_event(
                "wss://relay.example.com", "challenge"
            )
            websocket = FakeWebSocket(
                [
                    json.dumps(["AUTH", "challenge"]),
                    json.dumps(
                        ["CLOSED", "subscription", "auth-required: authenticate"]
                    ),
                    json.dumps(["OK", auth_event["id"], True, ""]),
                    json.dumps(["EOSE", "subscription"]),
                ]
            )

            with patch.object(
                self.discovery, "build_auth_event", return_value=auth_event
            ):
                response = await self.discovery.receive_with_auth(
                    websocket,
                    "wss://relay.example.com",
                    5,
                    ["REQ", "subscription", {"kinds": [1]}],
                )

            self.assertEqual(response, ["EOSE", "subscription"])
            self.assertEqual(
                websocket.sent,
                [
                    ["AUTH", auth_event],
                    ["REQ", "subscription", {"kinds": [1]}],
                ],
            )

        asyncio.run(run_test())

    def test_receive_with_auth_reports_rejection(self):
        async def run_test():
            auth_event = self.discovery.build_auth_event(
                "wss://relay.example.com", "challenge"
            )
            websocket = FakeWebSocket(
                [
                    json.dumps(["AUTH", "challenge"]),
                    json.dumps(
                        ["OK", auth_event["id"], False, "restricted: not a member"]
                    ),
                ]
            )

            with patch.object(
                self.discovery, "build_auth_event", return_value=auth_event
            ):
                with self.assertRaisesRegex(PermissionError, "not a member"):
                    await self.discovery.receive_with_auth(
                        websocket, "wss://relay.example.com", 5
                    )

        asyncio.run(run_test())


class CanonicalRelayUrlTests(unittest.TestCase):
    def test_host_and_default_port_collapse(self):
        self.assertEqual(canonical_relay_url("nos.lol:443"), "nos.lol")
        self.assertEqual(canonical_relay_url("wss://nos.lol:443"), "wss://nos.lol")
        self.assertEqual(canonical_relay_url("relay.example.com:8443"), "relay.example.com:8443")

    def test_default_port_depends_on_scheme(self):
        self.assertEqual(canonical_relay_url("ws://relay.example:80/chat"), "ws://relay.example/chat")
        self.assertEqual(canonical_relay_url("ws://relay.example:443"), "ws://relay.example:443")
        self.assertEqual(canonical_relay_url("wss://relay.example:80"), "wss://relay.example:80")
        self.assertEqual(canonical_relay_url("relay.example:80"), "relay.example:80")

    def test_csv_keeps_passing_url_and_prefers_omitted_default_port(self):
        urls = [
            "127.0.0.1:443/only",
            "127.0.0.1:443/explicit-first", "127.0.0.1/explicit-first",
            "wss://127.0.0.1/bare-first", "wss://127.0.0.1:443/bare-first",
            "ws://127.0.0.1:80", "WS://127.0.0.1", "ws://127.0.0.1:443",
            "ws://127.0.0.1:80/only",
        ]
        expected = [
            "127.0.0.1:443/only", "127.0.0.1/explicit-first", "wss://127.0.0.1/bare-first",
            "WS://127.0.0.1", "ws://127.0.0.1:443", "ws://127.0.0.1:80/only",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "geo.csv"
            database.write_text("2130706433,2130706433,XX,,,,,10,20\n")
            output = Path(tmp) / "relays.csv"
            script = Path(__file__).resolve().parents[1] / "relays_geo_lookup.py"
            subprocess.run(
                [sys.executable, script, output, "--db", database],
                input="\n".join(urls), text=True, capture_output=True, check=True,
            )
            with output.open(newline="") as f:
                self.assertEqual([row["Relay URL"] for row in csv.DictReader(f)], expected)


class ProbeTests(unittest.IsolatedAsyncioTestCase):
    async def probe(self, *replies):
        discovery = NostrRelayDiscovery(
            "wss://relay.example.com", private_key="01".zfill(64)
        )
        websocket = FakeWebSocket([json.dumps(reply) for reply in replies])
        with patch.object(discovery, "generate_subscription_id", return_value="sub"):
            result = await discovery._probe_on_socket(
                websocket, "wss://relay.example.com"
            )
        return result, websocket.sent

    async def test_notice_before_eose_does_not_fail_the_relay(self):
        result, sent = await self.probe(["NOTICE", "welcome"], ["EOSE", "sub"])
        self.assertEqual(result, (True, False))
        self.assertEqual([message[0] for message in sent], ["REQ", "CLOSE"])

    async def test_auth_challenge_after_rejected_req(self):
        with patch.object(
            NostrRelayDiscovery, "build_auth_event", return_value={"id": "auth"}
        ):
            result, sent = await self.probe(
                ["CLOSED", "sub", "auth-required: sign in"],
                ["AUTH", "challenge"],
                ["OK", "auth", True, ""],
                ["EOSE", "sub"],
            )
        self.assertEqual(result, (True, True))
        self.assertEqual(
            [message[0] for message in sent], ["REQ", "AUTH", "REQ", "CLOSE"]
        )

    async def test_closed_subscription_still_fails(self):
        result, _ = await self.probe(["CLOSED", "sub", "restricted: members only"])
        self.assertEqual(result, (False, False))


class NormalizeRelayUrlTests(unittest.TestCase):
    def setUp(self):
        self.discovery = NostrRelayDiscovery("wss://relay.example.com")

    def test_default_wss_port_matches_bare_host(self):
        bare = self.discovery.normalize_relay_url("wss://nos.lol")
        with_port = self.discovery.normalize_relay_url("wss://nos.lol:443/")
        self.assertEqual(bare, "wss://nos.lol")
        self.assertEqual(with_port, bare)

    def test_non_default_port_is_kept(self):
        self.assertEqual(
            self.discovery.normalize_relay_url("wss://relay.example.com:8443"),
            "wss://relay.example.com:8443",
        )


if __name__ == "__main__":
    unittest.main()
