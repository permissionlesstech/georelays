import asyncio
import hashlib
import json
import unittest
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
