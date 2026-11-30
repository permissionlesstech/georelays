import json
import unittest
from unittest.mock import patch

from filter_bitchat_relays import supports_bitchat
from nostr_relay_discovery import NostrRelayDiscovery


RELAY_URL = "wss://relay.example"
SUBSCRIPTION = "subscription"
EVENT_ID = "probe-event-id"


class FakeWebSocket:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.sent = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass

    async def send(self, message):
        self.sent.append(json.loads(message))

    async def recv(self):
        return json.dumps(next(self.replies))


class CompatibilityTests(unittest.IsolatedAsyncioTestCase):
    async def probe(self, replies):
        websocket = FakeWebSocket(replies)
        discovery = NostrRelayDiscovery(RELAY_URL)

        def sign(kind, tags, content):
            return {
                "id": "auth-event-id" if kind == 22242 else EVENT_ID,
                "kind": kind, "tags": tags, "content": content,
            }

        with (
            patch.object(discovery, "generate_subscription_id", return_value=SUBSCRIPTION),
            patch("filter_bitchat_relays.websockets.connect", return_value=websocket),
            patch("filter_bitchat_relays.sign_event", side_effect=sign),
        ):
            compatible = await supports_bitchat(discovery, RELAY_URL)
        return compatible, websocket.sent

    async def test_rejected_read_never_publishes(self):
        compatible, sent = await self.probe([
            ["CLOSED", SUBSCRIPTION, "restricted: read denied"],
        ])
        self.assertFalse(compatible)
        self.assertEqual([message[0] for message in sent], ["REQ"])

    async def test_empty_successful_read_and_acknowledged_write_pass(self):
        compatible, sent = await self.probe([
            ["EOSE", SUBSCRIPTION],
            ["OK", "unrelated-event", False, "unrelated"],
            ["OK", EVENT_ID, True, ""],
        ])
        self.assertTrue(compatible)
        self.assertEqual([message[0] for message in sent], ["REQ", "CLOSE", "EVENT"])
        self.assertEqual(sent[0][2]["kinds"], [20000])
        self.assertEqual(sent[-1][1]["kind"], 20000)

    async def test_successful_read_with_rejected_write_fails(self):
        compatible, _ = await self.probe([
            ["EVENT", SUBSCRIPTION, {"kind": 20000}],
            ["OK", EVENT_ID, False, "restricted: write denied"],
        ])
        self.assertFalse(compatible)

    async def test_authentication_retries_the_subscription(self):
        compatible, sent = await self.probe([
            ["CLOSED", SUBSCRIPTION, "auth-required: authenticate"],
            ["AUTH", "challenge"],
            ["OK", "auth-event-id", True, ""],
            ["EOSE", SUBSCRIPTION],
            ["OK", EVENT_ID, True, ""],
        ])
        self.assertTrue(compatible)
        self.assertEqual([message[0] for message in sent], ["REQ", "AUTH", "REQ", "CLOSE", "EVENT"])
        self.assertEqual(sent[1][1]["tags"], [["relay", RELAY_URL], ["challenge", "challenge"]])
