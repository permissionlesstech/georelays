import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from embit import bech32, ec
import websockets

from filter_bitchat_relays import BitChatRelayFilter
from nostr_net import (
    AsyncDNSResolver,
    NostrSigner,
    canonical_relay_key,
    clean_relay_input_line,
    compact_json,
    load_nostr_private_key,
    verify_bitchat_on_websocket,
)
from nostr_relay_discovery import NostrRelayDiscovery


class FakeWebSocket:
    def __init__(self, messages):
        self.messages = iter(messages)
        self.sent = []
        self.sent_raw = []

    async def recv(self):
        return next(self.messages)

    async def send(self, message):
        self.sent_raw.append(message)
        self.sent.append(json.loads(message))


def _verify_event_signature(event: dict) -> bool:
    serialized = compact_json(
        [
            0,
            event["pubkey"],
            event["created_at"],
            event["kind"],
            event["tags"],
            event["content"],
        ]
    ).encode("utf-8")
    event_id = hashlib.sha256(serialized).digest()
    if event.get("id") != event_id.hex():
        return False
    pub = ec.PublicKey.from_xonly(bytes.fromhex(event["pubkey"]))
    sig = ec.SchnorrSig.parse(bytes.fromhex(event["sig"]))
    return pub.schnorr_verify(sig, event_id)


class NostrNetUnitTests(unittest.TestCase):
    def test_compact_json_has_no_extra_whitespace(self):
        s = compact_json(["EVENT", {"id": "abc", "tags": [["n", "test"]]}])
        self.assertEqual(s, '["EVENT",{"id":"abc","tags":[["n","test"]]}]')

    def test_clean_relay_input_line_handles_jq_quotes(self):
        self.assertEqual(
            clean_relay_input_line('  "wss://relay.damus.io"  \n'),
            "wss://relay.damus.io",
        )
        self.assertEqual(
            clean_relay_input_line("'wss://nos.lol'"),
            "wss://nos.lol",
        )
        self.assertEqual(
            clean_relay_input_line("wss://relay.primal.net"),
            "wss://relay.primal.net",
        )

    def test_canonical_relay_key_collapses_default_ports(self):
        self.assertEqual(
            canonical_relay_key("wss://NOS.LOL:443/"),
            canonical_relay_key("wss://nos.lol"),
        )
        self.assertEqual(
            canonical_relay_key("ws://example.com:80"),
            canonical_relay_key("ws://example.com/"),
        )
        self.assertNotEqual(
            canonical_relay_key("wss://example.com:8443"),
            canonical_relay_key("wss://example.com"),
        )

    def test_load_private_key_supports_hex_nsec_and_ephemeral(self):
        hex_key = "01".zfill(64)
        k_hex = load_nostr_private_key(hex_key)

        data5 = bech32.convertbits(bytes.fromhex(hex_key), 8, 5, True)
        nsec_key = bech32.bech32_encode(bech32.Encoding.BECH32, "nsec", data5)
        k_nsec = load_nostr_private_key(nsec_key)

        self.assertEqual(k_hex.xonly(), k_nsec.xonly())

        k_eph = load_nostr_private_key(None)
        self.assertEqual(len(k_eph.xonly()), 32)

        with self.assertRaises(ValueError):
            load_nostr_private_key("not-hex")
        with self.assertRaises(ValueError):
            load_nostr_private_key("nsec1invalidbech32")

    def test_dns_resolver_caches_and_handles_nodata_ipv6_fallback(self):
        async def run_test():
            resolver = AsyncDNSResolver(
                dns_concurrency=8,
                ipv4_timeout=1.0,
                ipv6_timeout=1.0,
                allow_private_ips=False,
            )
            calls = []

            async def fake_getaddrinfo(host, port, *, family=0, type=0):
                calls.append((host, family))
                if host == "v4.example":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", port))]
                if host == "nx.example":
                    raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
                if host == "v6only.example":
                    if family == socket.AF_INET:
                        raise socket.gaierror(socket.EAI_NODATA, "No address associated")
                    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1111", port, 0, 0))]
                if host == "flaky.example":
                    if calls.count(("flaky.example", socket.AF_INET)) == 1:
                        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure")
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("5.6.7.8", port))]
                raise AssertionError(f"unexpected host {host}")

            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_getaddrinfo):
                # Private IP literal is blocked when allow_private_ips=False
                self.assertEqual(await resolver.resolve("127.0.0.1", 443), [])
                # Public IP literal bypasses getaddrinfo
                self.assertEqual(await resolver.resolve("1.1.1.1", 443), ["1.1.1.1"])

                # Positive result cached
                self.assertEqual(await resolver.resolve("v4.example", 443), ["1.2.3.4"])
                self.assertEqual(await resolver.resolve("v4.example", 443), ["1.2.3.4"])
                self.assertEqual(calls.count(("v4.example", socket.AF_INET)), 1)

                # NXDOMAIN skips IPv6 fallback and caches negative
                self.assertEqual(await resolver.resolve("nx.example", 443), [])
                self.assertEqual(await resolver.resolve("nx.example", 443), [])
                self.assertEqual(calls.count(("nx.example", socket.AF_INET)), 1)
                self.assertEqual(calls.count(("nx.example", socket.AF_INET6)), 0)

                # EAI_NODATA falls back to AF_INET6
                self.assertEqual(await resolver.resolve("v6only.example", 443), ["2606:4700:4700::1111"])
                self.assertEqual(calls.count(("v6only.example", socket.AF_INET6)), 1)

                # EAI_AGAIN retries once and succeeds
                self.assertEqual(await resolver.resolve("flaky.example", 443), ["5.6.7.8"])
                self.assertEqual(calls.count(("flaky.example", socket.AF_INET)), 2)

        asyncio.run(run_test())


class BitChatProtocolTests(unittest.TestCase):
    def setUp(self):
        self.signer = NostrSigner(load_nostr_private_key("02".zfill(64)))

    def test_verify_bitchat_passes_on_eose_and_ok(self):
        async def run_test():
            captured_ids = {}

            class DynamicWS:
                def __init__(self):
                    self.sent = []
                    self.queue = asyncio.Queue()

                async def send(self, msg):
                    parsed = json.loads(msg)
                    self.sent.append(parsed)
                    if parsed[0] == "REQ":
                        captured_ids["sub"] = parsed[1]
                        await self.queue.put(json.dumps(["EOSE", parsed[1]]))
                    elif parsed[0] == "EVENT":
                        captured_ids["ev"] = parsed[1]["id"]
                        await self.queue.put(json.dumps(["OK", parsed[1]["id"], True, ""]))

                async def recv(self):
                    return await self.queue.get()

            ws = DynamicWS()
            ok, reason = await verify_bitchat_on_websocket(
                ws, "wss://relay.example.com", self.signer, timeout=3.0
            )
            self.assertTrue(ok)
            self.assertEqual(reason, "ok")
            # Confirm CLOSE was sent for the subscription
            self.assertIn(["CLOSE", captured_ids["sub"]], ws.sent)

        asyncio.run(run_test())

    def test_verify_bitchat_rejects_read_closed_even_if_write_ok(self):
        async def run_test():
            class ReadRejectedWS:
                def __init__(self):
                    self.queue = asyncio.Queue()

                async def send(self, msg):
                    parsed = json.loads(msg)
                    if parsed[0] == "REQ":
                        await self.queue.put(
                            json.dumps(["CLOSED", parsed[1], "kinds not supported"])
                        )
                    elif parsed[0] == "EVENT":
                        await self.queue.put(json.dumps(["OK", parsed[1]["id"], True, ""]))

                async def recv(self):
                    return await self.queue.get()

            ok, reason = await verify_bitchat_on_websocket(
                ReadRejectedWS(), "wss://relay.example.com", self.signer, timeout=3.0
            )
            self.assertFalse(ok)
            self.assertIn("read_closed", reason)

        asyncio.run(run_test())

    def test_verify_bitchat_handles_write_auth_required_before_auth_frame(self):
        async def run_test():
            test_case = self

            class ReverseAuthWS:
                def __init__(self):
                    self.queue = asyncio.Queue()
                    self.authed = False

                async def send(self, msg):
                    parsed = json.loads(msg)
                    if parsed[0] == "REQ":
                        await self.queue.put(json.dumps(["EOSE", parsed[1]]))
                    elif parsed[0] == "EVENT":
                        if not self.authed:
                            # Send OK false auth-required BEFORE AUTH challenge!
                            await self.queue.put(
                                json.dumps(["OK", parsed[1]["id"], False, "auth-required: login"])
                            )
                            await self.queue.put(json.dumps(["AUTH", "chal-123"]))
                        else:
                            await self.queue.put(json.dumps(["OK", parsed[1]["id"], True, ""]))
                    elif parsed[0] == "AUTH":
                        test_case.assertTrue(_verify_event_signature(parsed[1]))
                        self.authed = True
                        await self.queue.put(json.dumps(["OK", parsed[1]["id"], True, ""]))

                async def recv(self):
                    return await self.queue.get()

            ok, reason = await verify_bitchat_on_websocket(
                ReverseAuthWS(), "wss://relay.example.com", self.signer, timeout=3.0
            )
            self.assertTrue(ok)
            self.assertEqual(reason, "ok")

        asyncio.run(run_test())

    def test_verify_bitchat_proactive_auth_rejected_still_passes_if_unauth_allowed(self):
        async def run_test():
            class OptionalProactiveAuthWS:
                def __init__(self):
                    self.queue = asyncio.Queue()
                    self.pending_req = None
                    self.pending_ev = None

                async def send(self, msg):
                    parsed = json.loads(msg)
                    if parsed[0] == "REQ":
                        self.pending_req = parsed[1]
                        await self.queue.put(json.dumps(["AUTH", "optional-chal"]))
                    elif parsed[0] == "EVENT":
                        self.pending_ev = parsed[1]["id"]
                    elif parsed[0] == "AUTH":
                        await self.queue.put(
                            json.dumps(["OK", parsed[1]["id"], False, "unknown pubkey"])
                        )
                        # Relay still permits unauthenticated kind 20000 read+write
                        await self.queue.put(json.dumps(["EOSE", self.pending_req]))
                        await self.queue.put(
                            json.dumps(["OK", self.pending_ev, True, ""])
                        )

                async def recv(self):
                    return await self.queue.get()

            ok, reason = await verify_bitchat_on_websocket(
                OptionalProactiveAuthWS(), "wss://relay.example.com", self.signer, timeout=3.0
            )
            self.assertTrue(ok)
            self.assertEqual(reason, "ok")

        asyncio.run(run_test())

    def test_verify_bitchat_preserves_interleaved_responses_during_auth(self):
        async def run_test():
            class InterleavedWS:
                def __init__(self):
                    self.queue = asyncio.Queue()
                    self.sub = None
                    self.ev_id = None

                async def send(self, msg):
                    parsed = json.loads(msg)
                    if parsed[0] == "REQ":
                        self.sub = parsed[1]
                        await self.queue.put(json.dumps(["AUTH", "chal-interleave"]))
                    elif parsed[0] == "EVENT":
                        self.ev_id = parsed[1]["id"]
                    elif parsed[0] == "AUTH":
                        # Relay delivers EOSE and EVENT OK BEFORE AUTH OK
                        await self.queue.put(json.dumps(["EOSE", self.sub]))
                        await self.queue.put(json.dumps(["OK", self.ev_id, True, ""]))
                        await self.queue.put(json.dumps(["OK", parsed[1]["id"], True, ""]))

                async def recv(self):
                    return await self.queue.get()

            ok, reason = await verify_bitchat_on_websocket(
                InterleavedWS(), "wss://relay.example.com", self.signer, timeout=3.0
            )
            self.assertTrue(ok)
            self.assertEqual(reason, "ok")

        asyncio.run(run_test())


class DiscoveryUnitTests(unittest.TestCase):
    def test_extract_relays_caches_and_never_emits_empty_string(self):
        disc = NostrRelayDiscovery("wss://relay.example.com")
        events = [
            {
                "kind": 10002,
                "tags": [
                    ["r", "wss://NOS.LOL:443/"],
                    ["r", "wss://nos.lol"],
                    ["r", "ws://insecure.example.com"],
                    ["r", "wss://relay.example.com/with-path"],
                    ["r", ""],
                    ["p", "a" * 64, ""],
                    ["p", "b" * 64, "wss://relay.damus.io/"],
                ],
            }
        ]
        extracted = disc.extract_relays_from_events(events)
        self.assertEqual(extracted, {"wss://nos.lol", "wss://relay.damus.io"})
        self.assertNotIn("", extracted)
        self.assertEqual(disc.stats.events_processed, 1)

    def test_extract_relays_prunes_unroutable_hosts(self):
        disc = NostrRelayDiscovery("wss://relay.example.com")
        events = [
            {
                "kind": 10002,
                "tags": [
                    ["r", "wss://abcdef.onion"],
                    ["r", "wss://umbrel.local:4848"],
                    ["r", "wss://localhost"],
                    ["r", "wss://192.168.1.10"],
                    ["r", "wss://127.0.0.1"],
                    ["r", "wss://singlelabel"],
                    ["r", "wss://relay.damus.io"],
                ],
            }
        ]
        extracted = disc.extract_relays_from_events(events)
        self.assertEqual(extracted, {"wss://relay.damus.io"})

    def test_load_existing_results_collapses_443_duplicates(self):
        async def run_test():
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "existing.json"
                path.write_text(
                    json.dumps(
                        {
                            "functioning_relays": [
                                "wss://nos.lol",
                                "wss://nos.lol:443",
                                "wss://NOS.LOL/",
                                "wss://relay.example.com:8443",
                            ]
                        }
                    )
                )
                disc = NostrRelayDiscovery("wss://relay.damus.io", output_file=str(path))
                loaded = await disc.load_existing_results()
                self.assertTrue(loaded)
                self.assertEqual(
                    {url for url, _ in disc.to_visit},
                    {"wss://nos.lol", "wss://relay.example.com:8443"},
                )

        asyncio.run(run_test())

    def test_fetch_breaks_immediately_on_closed_subscription(self):
        async def run_test():
            disc = NostrRelayDiscovery(
                "wss://relay.example.com", fetch_timeout=10.0, idle_timeout=5.0
            )

            class ClosedWS:
                def __init__(self):
                    self.queue = asyncio.Queue()

                async def send(self, msg):
                    parsed = json.loads(msg)
                    if parsed[0] == "REQ":
                        await self.queue.put(
                            json.dumps(["CLOSED", parsed[1], "restricted"])
                        )

                async def recv(self):
                    return await self.queue.get()

            loop = asyncio.get_running_loop()
            t0 = loop.time()
            events = await disc._fetch_filter_on_socket(
                ClosedWS(), "wss://relay.example.com", {"kinds": [10002], "limit": 10}, (10002,)
            )
            elapsed = loop.time() - t0
            self.assertEqual(events, [])
            self.assertLess(elapsed, 0.5)

        asyncio.run(run_test())


class LocalMockRelayIntegrationTests(unittest.TestCase):
    def test_end_to_end_filter_and_cli(self):
        async def run_test():
            conn_counts = {
                "good": 0,
                "readonly": 0,
                "writeonly": 0,
                "auth_write": 0,
                "strict_compact": 0,
            }

            async def make_handler(mode):
                async def handler(ws):
                    conn_counts[mode] += 1
                    authed = False
                    async for raw in ws:
                        msg = json.loads(raw)
                        t = msg[0]
                        if t == "REQ":
                            sub = msg[1]
                            if mode == "writeonly":
                                await ws.send(compact_json(["CLOSED", sub, "kinds not supported"]))
                            else:
                                await ws.send(compact_json(["EOSE", sub]))
                        elif t == "EVENT":
                            ev = msg[1]
                            if mode == "strict_compact" and ": " in raw:
                                await ws.send(
                                    compact_json(["OK", ev["id"], False, "invalid: ID doesn't match content"])
                                )
                                continue
                            if not _verify_event_signature(ev):
                                await ws.send(compact_json(["OK", ev["id"], False, "bad sig"]))
                                continue
                            if mode == "readonly":
                                await ws.send(compact_json(["OK", ev["id"], False, "restricted"]))
                            elif mode == "auth_write" and not authed:
                                await ws.send(compact_json(["AUTH", "challenge-xyz"]))
                                await ws.send(
                                    compact_json(["OK", ev["id"], False, "auth-required: authenticate"])
                                )
                            else:
                                await ws.send(compact_json(["OK", ev["id"], True, ""]))
                        elif t == "AUTH":
                            ev = msg[1]
                            if _verify_event_signature(ev) and ev["kind"] == 22242:
                                authed = True
                                await ws.send(compact_json(["OK", ev["id"], True, ""]))
                            else:
                                await ws.send(compact_json(["OK", ev["id"], False, "bad auth"]))

                return handler

            servers = []
            urls = {}
            for mode in conn_counts:
                h = await make_handler(mode)
                srv = await websockets.serve(h, "127.0.0.1", 0)
                port = srv.sockets[0].getsockname()[1]
                servers.append(srv)
                urls[mode] = f"ws://127.0.0.1:{port}"

            try:
                # Include a duplicate trailing-slash spelling of "good" to verify
                # single-probe canonical deduplication.
                candidates = [
                    f'"{urls["good"]}"',
                    f'"{urls["good"]}/"',
                    f'"{urls["readonly"]}"',
                    f'"{urls["writeonly"]}"',
                    f'"{urls["auth_write"]}"',
                    f'"{urls["strict_compact"]}"',
                ]

                flt = BitChatRelayFilter(
                    concurrency=10,
                    timeout=4.0,
                    open_timeout=2.0,
                    allow_private_ips=True,
                )
                passed = await flt.filter_relays(candidates)

                self.assertEqual(
                    set(passed),
                    {
                        urls["good"],
                        f'{urls["good"]}/',
                        urls["auth_write"],
                        urls["strict_compact"],
                    },
                )
                # Duplicate spelling of "good" must only open ONE connection
                self.assertEqual(conn_counts["good"], 1)

                # Also verify filter_bitchat_relays.py CLI end-to-end
                script = Path(__file__).resolve().parents[1] / "filter_bitchat_relays.py"
                env = os.environ.copy()
                env["CONCURRENCY"] = "10"
                env["NOSTR_SECRET_KEY"] = "03".zfill(64)
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [sys.executable, str(script), "--dedupe", "--allow-private", "--timeout", "4"],
                    input="\n".join(candidates) + "\n",
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                cli_passed = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
                self.assertEqual(
                    cli_passed,
                    {urls["good"], urls["auth_write"], urls["strict_compact"]},
                )
            finally:
                for srv in servers:
                    srv.close()
                    await srv.wait_closed()

        asyncio.run(run_test())

    def test_discovery_single_connection_nip65_fallback_and_inline_bitchat(self):
        async def run_test():
            conn_counts = {"seed": 0, "leaf_bitchat": 0, "leaf_nobitchat": 0}
            urls = {}

            async def leaf_bitchat_handler(ws):
                conn_counts["leaf_bitchat"] += 1
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg[0] == "REQ":
                        await ws.send(compact_json(["EOSE", msg[1]]))
                    elif msg[0] == "EVENT":
                        await ws.send(compact_json(["OK", msg[1]["id"], True, ""]))

            async def leaf_nobitchat_handler(ws):
                conn_counts["leaf_nobitchat"] += 1
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg[0] == "REQ":
                        flt = msg[2]
                        if 20000 in flt.get("kinds", []):
                            await ws.send(compact_json(["CLOSED", msg[1], "unsupported"]))
                        else:
                            await ws.send(compact_json(["EOSE", msg[1]]))
                    elif msg[0] == "EVENT":
                        await ws.send(compact_json(["OK", msg[1]["id"], False, "blocked"]))

            srv_leaf1 = await websockets.serve(leaf_bitchat_handler, "127.0.0.1", 0)
            srv_leaf2 = await websockets.serve(leaf_nobitchat_handler, "127.0.0.1", 0)
            p1 = srv_leaf1.sockets[0].getsockname()[1]
            p2 = srv_leaf2.sockets[0].getsockname()[1]
            urls["leaf_bitchat"] = f"ws://127.0.0.1:{p1}"
            urls["leaf_nobitchat"] = f"ws://127.0.0.1:{p2}"

            # Seed relay has NO kind 10002 events, only kind 3 follow list -> tests fallback!
            async def seed_handler(ws):
                conn_counts["seed"] += 1
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg[0] == "REQ":
                        sub, flt = msg[1], msg[2]
                        kinds = flt.get("kinds", [])
                        if 1 in kinds:
                            await ws.send(compact_json(["EOSE", sub]))
                        elif 20000 in kinds:
                            await ws.send(compact_json(["EOSE", sub]))
                        elif 10002 in kinds:
                            # Return 0 kind-10002 events to trigger kind-3 fallback
                            await ws.send(compact_json(["EOSE", sub]))
                        elif 3 in kinds:
                            ev = {
                                "id": "a" * 64,
                                "pubkey": "b" * 64,
                                "created_at": 1700000000,
                                "kind": 3,
                                "tags": [
                                    ["r", "wss://example.invalid:443/"],
                                    ["p", "c" * 64, ""],
                                ],
                                "content": "",
                                "sig": "d" * 128,
                            }
                            await ws.send(compact_json(["EVENT", sub, ev]))
                            await ws.send(compact_json(["EOSE", sub]))
                    elif msg[0] == "EVENT":
                        await ws.send(compact_json(["OK", msg[1]["id"], True, ""]))

            srv_seed = await websockets.serve(seed_handler, "127.0.0.1", 0)
            p0 = srv_seed.sockets[0].getsockname()[1]
            urls["seed"] = f"ws://127.0.0.1:{p0}"

            try:
                with tempfile.TemporaryDirectory() as tmp:
                    out_json = Path(tmp) / "results.json"
                    out_bc = Path(tmp) / "bitchat.txt"
                    # Pre-populate existing results including a duplicate :443 entry
                    out_json.write_text(
                        json.dumps(
                            {
                                "functioning_relays": [
                                    urls["seed"],
                                    urls["leaf_bitchat"],
                                    urls["leaf_nobitchat"],
                                ]
                            }
                        )
                    )

                    disc = NostrRelayDiscovery(
                        urls["seed"],
                        max_depth=1,
                        connection_timeout=3,
                        output_file=str(out_json),
                        batch_size=10,
                        check_bitchat=True,
                        bitchat_output_file=str(out_bc),
                        bitchat_timeout=3.0,
                        fetch_timeout=4.0,
                        idle_timeout=2.0,
                        allow_private_ips=True,
                    )
                    functioning = await disc.discover_relays()
                    disc.save_results()
                    disc.save_bitchat_results()

                    # All 3 local relays verified functioning
                    self.assertEqual(
                        functioning,
                        {urls["seed"], urls["leaf_bitchat"], urls["leaf_nobitchat"]},
                    )
                    # Existing relay verification stats populated accurately
                    self.assertEqual(disc.stats.existing_relays_verified, 3)
                    self.assertEqual(disc.stats.existing_relays_failed, 0)
                    # Kind-3 fallback triggered on seed relay and processed 1 event
                    self.assertEqual(disc.stats.events_processed, 1)
                    # Empty strings never added to visited or functioning
                    self.assertNotIn("", disc.visited_relays)
                    self.assertNotIn("", disc.functioning_relays)
                    # Single WebSocket connection per relay (probe + BitChat + fetch reused!)
                    self.assertEqual(conn_counts["seed"], 1)
                    self.assertEqual(conn_counts["leaf_bitchat"], 1)
                    self.assertEqual(conn_counts["leaf_nobitchat"], 1)
                    # Inline BitChat verification accurately separated compatible vs incompatible
                    bc_lines = set(out_bc.read_text().splitlines())
                    self.assertEqual(bc_lines, {urls["seed"], urls["leaf_bitchat"]})
            finally:
                for srv in (srv_seed, srv_leaf1, srv_leaf2):
                    srv.close()
                    await srv.wait_closed()

        asyncio.run(run_test())


if __name__ == "__main__":
    unittest.main()
