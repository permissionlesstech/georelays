import asyncio
import gzip
import json
import contextlib
import io
import random
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from discovery_graph_cache import DAY, VERSION, DiscoveryGraphCache
from nostr_relay_discovery import FetchObservation, NostrRelayDiscovery, _AuthTrackingSocket
from scripts.benchmark_graph_cache import Network

SOURCE = "wss://source.example.net"
EDGE = "wss://edge.example.net"
NEW = "wss://new.example.net"
KEY = "01".zfill(64)


class GraphCacheTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.path = Path(self.root.name) / "graph.json.gz"

    def test_round_trip_and_cursor(self):
        cold = DiscoveryGraphCache(self.path, 100 * DAY)
        self.assertIsNone(cold.since(SOURCE))
        cold.observe(SOURCE, {EDGE}, full=True, complete=True)
        cold.save()
        warm = DiscoveryGraphCache(self.path, 100 * DAY + 60)
        self.assertTrue(warm.load())
        self.assertEqual(warm.since(SOURCE), 97 * DAY)
        self.assertEqual(warm.known_edges(SOURCE), {EDGE})
        self.assertEqual(warm.observe(SOURCE, {NEW}, full=False, complete=True), {EDGE, NEW})
        warm.save()
        restored = DiscoveryGraphCache(self.path, 100 * DAY + 120)
        self.assertTrue(restored.load())
        self.assertEqual(restored.known_edges(SOURCE), {EDGE, NEW})

    def test_scope_mismatch_forces_full_crawl(self):
        first = DiscoveryGraphCache(self.path, 100 * DAY, "identity-a")
        first.observe(SOURCE, {EDGE}, full=True, complete=True)
        first.save()
        second = DiscoveryGraphCache(self.path, 100 * DAY, "identity-b")
        self.assertFalse(second.load())
        self.assertIsNone(second.since(SOURCE))

    def test_partial_response_neither_replaces_nor_advances(self):
        cache = DiscoveryGraphCache(self.path, 100 * DAY)
        cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        original = cache.sources[SOURCE].last_refresh
        cache.now += 60
        self.assertEqual(cache.observe(SOURCE, {NEW}, full=True, complete=False), {EDGE, NEW})
        self.assertEqual(cache.sources[SOURCE].last_refresh, original)
        self.assertEqual(cache.known_edges(SOURCE), {EDGE})
        self.assertEqual(cache.observe(SOURCE, {NEW}, full=True, complete=True), {NEW})

    def test_overflow_switches_to_full_without_losing_current_edges(self):
        cache = DiscoveryGraphCache(self.path, 100 * DAY)
        cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        with patch("discovery_graph_cache.MAX_EDGES_PER_SOURCE", 1):
            self.assertEqual(cache.observe(SOURCE, {NEW}, full=False, complete=True), {EDGE, NEW})
        self.assertIsNone(cache.since(SOURCE))
        self.assertEqual(cache.edge_count, 0)

    def test_stale_future_or_invalid_state(self):
        now = 100 * DAY
        for bad in ("ws://edge.example.net", "wss://127.0.0.1", "wss://foo.local", "wss://edge.example.net:443", "wss://edge.example.net/path"):
            with self.subTest(bad=bad):
                self.path.write_bytes(gzip.compress(json.dumps({"version": VERSION, "scope": "ephemeral", "sources": [
                    [SOURCE, now, now, [bad]]
                ]}).encode()))
                cache = DiscoveryGraphCache(self.path, now)
                self.assertFalse(cache.load())
                self.assertIsNone(cache.since(SOURCE))
        self.path.write_bytes(gzip.compress(json.dumps({"version": VERSION, "scope": "ephemeral", "sources": [
            [SOURCE, now + 1, now, [EDGE]]
        ]}).encode()))
        self.assertFalse(DiscoveryGraphCache(self.path, now).load())
        self.path.write_bytes(b"not gzip")
        self.assertFalse(DiscoveryGraphCache(self.path, now).load())

    def test_staggered_full_refresh_and_expiry(self):
        cache = DiscoveryGraphCache(self.path, 100 * DAY)
        sources = [f"wss://source-{i}.example.net" for i in range(700)]
        for source in sources:
            cache.observe(source, {EDGE}, full=True, complete=True)
        full_counts = []
        for day in range(101, 108):
            cache.now = day * DAY
            due = [source for source in sources if cache.since(source) is None]
            full_counts.append(len(due))
            for source in due:
                cache.observe(source, {EDGE}, full=True, complete=True)
        self.assertEqual(sum(full_counts), len(sources))
        self.assertLess(max(full_counts), 150)
        cache.now += 22 * DAY
        self.assertIsNone(cache.since(SOURCE))
        self.assertFalse(cache.known_edges(sources[0]))

    def test_default_off_and_path_collision(self):
        crawler = NostrRelayDiscovery(SOURCE, private_key=KEY)
        self.assertIsNone(crawler._graph_cache)
        with self.assertRaises(ValueError):
            NostrRelayDiscovery(SOURCE, private_key=KEY, output_file=str(self.path), graph_cache_file=str(self.path))


class DiscoveryDeltaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        path = Path(self.root.name) / "graph.json.gz"
        self.crawler = NostrRelayDiscovery(SOURCE, private_key=KEY, graph_cache_file=str(path))
        self.cache = self.crawler._graph_cache
        self.cache.now = 100 * DAY
        self.sem = asyncio.Semaphore(1)

    async def test_empty_completed_delta_keeps_edges_no_kind3_fallback(self):
        self.cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        self.cache.now += 30
        with patch.object(self.crawler, "_fetch_filter_observation", new=AsyncMock(return_value=FetchObservation([], True))) as fetch, \
             patch.object(self.crawler, "_fetch_filter_on_socket", new=AsyncMock()) as fallback:
            self.assertEqual(await self.crawler._fetch_discovery_edges_on_socket(None, SOURCE, self.sem), {EDGE})
        self.assertIn("since", fetch.call_args.args[2])
        fallback.assert_not_called()

    async def test_delta_reuses_graph_but_filters_untrusted_new_urls(self):
        self.cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        self.cache.now += 30
        events = [{"kind": 10002, "tags": [["r", NEW], ["r", "wss://127.0.0.1"], ["r", "wss://new.example.net:443"]]}]
        with patch.object(self.crawler, "_fetch_filter_observation", new=AsyncMock(return_value=FetchObservation(events, True))):
            self.assertEqual(await self.crawler._fetch_discovery_edges_on_socket(None, SOURCE, self.sem), {EDGE, NEW})
        self.assertEqual(self.crawler.stats.events_processed, 1)

    async def test_empty_full_uses_existing_fallback_without_caching(self):
        fallback_events = [{"kind": 3, "tags": [["r", EDGE]]}]
        with patch.object(self.crawler, "_fetch_filter_observation", new=AsyncMock(return_value=FetchObservation([], True))), \
             patch.object(self.crawler, "_fetch_filter_on_socket", new=AsyncMock(return_value=fallback_events)) as fallback:
            self.assertEqual(await self.crawler._fetch_discovery_edges_on_socket(None, SOURCE, self.sem), {EDGE})
        self.assertNotIn(SOURCE, self.cache.sources)
        self.assertEqual(fallback.call_args.args[2]["kinds"], [3])

    async def test_limit_and_eose_are_distinguished(self):
        class Socket:
            def __init__(self, frames):
                self.frames = iter(frames)

            async def recv(self):
                return json.dumps(next(self.frames))

            async def send(self, msg):
                pass

        event = {"kind": 10002, "created_at": 100 * DAY, "tags": [["r", EDGE]]}
        with patch.object(self.crawler, "generate_subscription_id", return_value="sub"):
            result = await self.crawler._fetch_filter_observation(Socket([["EVENT", "sub", event], ["EOSE", "sub"]]), SOURCE, {"limit": 2}, (10002,))
            self.assertTrue(result.complete)
            result = await self.crawler._fetch_filter_observation(Socket([["EVENT", "sub", event]]), SOURCE, {"limit": 1}, (10002,))
            self.assertFalse(result.complete)


class GraphCacheStressTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.path = Path(self.root.name) / "graph.json.gz"
        self.now = 100 * DAY

    def test_randomized_observations_and_roundtrips(self):
        """Independent set model across mixed full/delta/partial observations."""
        rng = random.Random(6526)
        sources = [f"wss://source-{i}.example.net" for i in range(32)]
        targets = [f"wss://target-{i}.example.net" for i in range(80)]
        model = {}
        cache = DiscoveryGraphCache(self.path, self.now)
        for step in range(3000):
            cache.now += rng.randint(1, 60)
            source = rng.choice(sources)
            edges = set(rng.sample(targets, rng.randrange(0, 9)))
            prior = model.get(source)
            known = prior[0] if prior else set()
            full = prior is None or rng.random() < .22
            complete = rng.random() < .75
            expected = edges if full and complete else known | edges
            actual = cache.observe(source, edges, full=full, complete=complete)
            self.assertEqual(actual, expected)
            # Returned sets must be detached from persistent state.
            actual.add("wss://mutated.example.net")
            if complete:
                if expected:
                    model[source] = (expected.copy(), cache.now, cache.now if full else prior[2])
                else:
                    model.pop(source, None)
            if step % 23 == 0:
                cache.save()
                restored = DiscoveryGraphCache(self.path, cache.now)
                self.assertTrue(restored.load())
                cache = restored
            self.assertEqual(cache.edge_count, sum(len(row[0]) for row in model.values()))
            self.assertEqual(
                {source: (record.edges, record.last_refresh, record.last_full)
                 for source, record in cache.sources.items()},
                model,
            )

    def test_rejects_corrupt_oversized_and_duplicate_snapshots(self):
        valid = [SOURCE, self.now, self.now, [EDGE]]
        invalid_rows = [
            [valid, valid],
            [[SOURCE, True, 0, [EDGE]]],
            [[SOURCE, self.now, self.now + 1, [EDGE]]],
            [[SOURCE, self.now, self.now, [EDGE, EDGE]]],
            [[SOURCE, self.now, self.now, []]],
            [[SOURCE, self.now, self.now, {"edge": EDGE}]],
            [[SOURCE, self.now, self.now, [None]]],
            [[SOURCE, self.now, self.now, ["wss://example.net@127.0.0.1"]]],
            [[SOURCE, self.now - 22 * DAY, self.now - 22 * DAY, [EDGE]], valid],
        ]
        for rows in invalid_rows:
            with self.subTest(rows=rows):
                data = {"version": VERSION, "scope": "ephemeral", "sources": rows}
                self.path.write_bytes(gzip.compress(json.dumps(data).encode()))
                cache = DiscoveryGraphCache(self.path, self.now)
                cache.observe(SOURCE, {NEW}, full=True, complete=True)
                self.assertFalse(cache.load())
                self.assertEqual(cache.sources, {})
                self.assertEqual(cache.edge_count, 0)
        data = gzip.compress(json.dumps({"version": VERSION, "scope": "ephemeral",
                                         "sources": [valid]}).encode())
        for payload in (data[:-5], data[:10], b"\x1f\x8b\x08\x00", b"invalid"):
            with self.subTest(payload_len=len(payload)):
                self.path.write_bytes(payload)
                self.assertFalse(DiscoveryGraphCache(self.path, self.now).load())
        self.path.write_bytes(data)
        for setting, limit in (("MAX_COMPRESSED_BYTES", len(data) - 1),
                               ("MAX_RAW_BYTES", 10),
                               ("MAX_SOURCES", 0), ("MAX_EDGES", 0),
                               ("MAX_EDGES_PER_SOURCE", 0)):
            with self.subTest(setting=setting), patch("discovery_graph_cache." + setting, limit):
                self.assertFalse(DiscoveryGraphCache(self.path, self.now).load())
        self.assertTrue(DiscoveryGraphCache(self.path, self.now).load())

    def test_failed_atomic_write_preserves_last_good_snapshot(self):
        cache = DiscoveryGraphCache(self.path, self.now)
        cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        cache.save()
        previous = self.path.read_bytes()
        cache.now += 60
        cache.observe(SOURCE, {NEW}, full=True, complete=True)
        for target in ("discovery_graph_cache.os.fsync", "discovery_graph_cache.os.replace"):
            with self.subTest(target=target), patch(target, side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    cache.save()
            self.assertEqual(self.path.read_bytes(), previous)
            self.assertEqual(list(self.path.parent.glob(".relay-graph-*")), [])
        with patch("discovery_graph_cache.MAX_RAW_BYTES", 10):
            with self.assertRaises(ValueError):
                cache.save()
        self.assertEqual(self.path.read_bytes(), previous)
        restored = DiscoveryGraphCache(self.path, cache.now)
        self.assertTrue(restored.load())
        self.assertEqual(restored.known_edges(SOURCE), {EDGE})

    def test_load_rejects_old_anonymous_cache_version(self):
        self.path.write_bytes(gzip.compress(json.dumps({
            "version": VERSION - 1, "scope": "ephemeral",
            "sources": [[SOURCE, self.now, self.now, [EDGE]]]
        }).encode()))
        self.assertFalse(DiscoveryGraphCache(self.path, self.now).load())

    def test_explicit_key_isolation(self):
        first = NostrRelayDiscovery(SOURCE, private_key=KEY,
                                    graph_cache_file=str(self.path))
        first._graph_cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        first._graph_cache.save()
        same = NostrRelayDiscovery(SOURCE, private_key=KEY,
                                   graph_cache_file=str(self.path))
        other = NostrRelayDiscovery(SOURCE, private_key="02".zfill(64),
                                    graph_cache_file=str(self.path))
        anonymous = NostrRelayDiscovery(SOURCE, graph_cache_file=str(self.path))
        self.assertEqual(same._graph_cache.known_edges(SOURCE), {EDGE})
        self.assertEqual(other._graph_cache.known_edges(SOURCE), set())
        self.assertEqual(anonymous._graph_cache.known_edges(SOURCE), set())

    def test_total_capacity_overflow_does_not_truncate_candidates(self):
        cache = DiscoveryGraphCache(self.path, self.now)
        cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        second = "wss://second.example.net"
        cache.observe(second, {NEW}, full=True, complete=True)
        with patch("discovery_graph_cache.MAX_EDGES", 2):
            self.assertEqual(cache.observe(SOURCE, {NEW}, full=False, complete=True),
                             {EDGE, NEW})
        self.assertEqual(cache.edge_count, 1)
        self.assertEqual(cache.known_edges(second), {NEW})
        self.assertIsNone(cache.since(SOURCE))


class WireAndAuthenticationStressTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.path = Path(self.root.name) / "cache.gz"
        self.crawler = NostrRelayDiscovery(SOURCE, graph_cache_file=str(self.path),
                                          fetch_timeout=.2, idle_timeout=.01)
        self.cache = self.crawler._graph_cache
        self.cache.now = 100 * DAY
        self.cache.observe(SOURCE, {EDGE}, full=True, complete=True)
        self.cache.now += 60
        self.sem = asyncio.Semaphore(1)

    class Socket:
        def __init__(self, frames=()):
            self.frames = iter(frames)
            self.sent = []

        async def recv(self):
            try:
                return next(self.frames)
            except StopIteration:
                await asyncio.sleep(1)

        async def send(self, raw):
            self.sent.append(json.loads(raw))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

    async def test_wire_completion_matrix(self):
        event = {"kind": 10002, "created_at": 100 * DAY, "tags": [["r", NEW]]}
        enc = json.dumps
        good = enc(["EVENT", "sub", event])
        done = enc(["EOSE", "sub"])
        cases = [
            ([good, done], True),
            ([good, enc(["EOSE", "unrelated"]), done], True),
            ([good, enc(["CLOSED", "sub", "closed"])], False),
            ([good, enc(["EOSE", "unrelated"])], False),
            ([good], False),
            (["bad json", good, done], False),
            ([enc({"malformed": True}), good, done], False),
            ([enc(["EVENT", "sub", {"kind": 3, "tags": []}]), good, done], False),
            ([enc(["EVENT", "sub", {"kind": 10002, "created_at": 1, "tags": {}}]), done], False),
            ([enc(["EVENT", "sub", {"kind": 10002, "tags": []}]), done], False),
            ([enc(["EVENT", "sub", {"kind": 10002, "created_at": 1, "tags": ["bad"]}]), done], False),
            ([good, good, done], False),
        ]
        with patch.object(self.crawler, "generate_subscription_id", return_value="sub"):
            for frames, complete in cases:
                with self.subTest(frames=frames):
                    socket = self.Socket(frames)
                    result = await self.crawler._fetch_filter_observation(
                        socket, SOURCE, {"kinds": [10002], "limit": 2}, (10002,))
                    self.assertEqual(result.complete, complete)
                    self.assertEqual(socket.sent[-1], ["CLOSE", "sub"])

    async def test_ephemeral_auth_before_discovery_bypasses_cache(self):
        for stage in ("probe", "bitchat"):
            with self.subTest(stage=stage):
                self.cache.observe(SOURCE, {EDGE}, full=True, complete=True)
                socket = self.Socket()

                async def probe(ws, *_):
                    if stage == "probe":
                        await ws.send('["AUTH",{}]')
                    return True, stage == "probe"

                async def verify(ws, *args, **kwargs):
                    if stage == "bitchat":
                        await ws.send('["AUTH",{}]')
                    return True, "ok"

                self.crawler.check_bitchat = stage == "bitchat"
                self.crawler._bitchat_checked.clear()
                with patch.object(self.crawler._dns_resolver, "prepare_connect_kwargs",
                                  new=AsyncMock(return_value={})), \
                     patch("nostr_relay_discovery.websockets.connect", return_value=socket), \
                     patch.object(self.crawler, "_probe_on_socket", side_effect=probe), \
                     patch("nostr_relay_discovery.verify_bitchat_on_websocket", side_effect=verify), \
                     patch.object(self.crawler, "_fetch_filter_observation", new=AsyncMock()) as delta, \
                     patch.object(self.crawler, "_fetch_discovery_events_on_socket",
                                  new=AsyncMock(return_value=[{"tags": [["r", NEW]]}])) as full:
                    result = await self.crawler._probe_and_fetch_relay(
                        SOURCE, True, False, self.sem, self.sem)
                self.assertTrue(result[0])
                self.assertEqual(result[1], {NEW})
                self.assertIsNone(self.cache.since(SOURCE))
                delta.assert_not_called()
                full.assert_awaited_once()

    async def test_ephemeral_auth_during_delta_discards_preexisting_view(self):
        socket = _AuthTrackingSocket(self.Socket())

        async def auth_during_fetch(ws, *args, **kwargs):
            await ws.send('["AUTH",{}]')
            return FetchObservation([{"tags": [["r", NEW]]}], False)

        with patch.object(self.crawler, "_fetch_filter_observation", side_effect=auth_during_fetch) as delta, \
             patch.object(self.crawler, "_fetch_discovery_events_on_socket",
                          new=AsyncMock(return_value=[{"tags": [["r", NEW]]}])) as full:
            edges = await self.crawler._fetch_discovery_edges_on_socket(socket, SOURCE, self.sem)
        self.assertIn("since", delta.call_args.args[2])
        self.assertEqual(edges, {NEW})
        self.assertIsNone(self.cache.since(SOURCE))
        full.assert_awaited_once()

    async def test_actual_nip42_retry_forces_full_query_and_discards_cache(self):
        """Drive the actual AUTH handler, including its signed retry request."""
        class ChallengeSocket:
            def __init__(self):
                self.queue = asyncio.Queue()
                self.requests = []
                self.auth_events = []
                self.challenged = False

            async def recv(self):
                return await self.queue.get()

            async def send(self, raw):
                msg = json.loads(raw)
                if msg[0] == "AUTH":
                    event = msg[1]
                    self.auth_events.append(event)
                    await self.queue.put(json.dumps(["OK", event["id"], True, ""]))
                elif msg[0] == "REQ":
                    sub, flt = msg[1:]
                    self.requests.append(flt)
                    if not self.challenged:
                        self.challenged = True
                        await self.queue.put(json.dumps(["AUTH", "challenge"]))
                    else:
                        event = {"kind": 10002, "created_at": 100 * DAY,
                                 "tags": [["r", NEW]]}
                        await self.queue.put(json.dumps(["EVENT", sub, event]))
                        await self.queue.put(json.dumps(["EOSE", sub]))

        self.crawler.fetch_timeout = 2.0
        self.crawler.idle_timeout = .5
        raw_socket = ChallengeSocket()
        socket = _AuthTrackingSocket(raw_socket)
        edges = await self.crawler._fetch_discovery_edges_on_socket(socket, SOURCE, self.sem)
        self.assertEqual(edges, {NEW})
        self.assertEqual(len(raw_socket.auth_events), 1)
        event = raw_socket.auth_events[0]
        self.assertEqual(event["kind"], 22242)
        self.assertIn(["challenge", "challenge"], event["tags"])
        self.assertEqual(len(raw_socket.requests), 3)
        self.assertIn("since", raw_socket.requests[0])
        self.assertEqual(raw_socket.requests[0], raw_socket.requests[1])
        self.assertNotIn("since", raw_socket.requests[2])
        self.assertIsNone(self.cache.since(SOURCE))

    async def test_cancelled_fetch_preserves_persisted_cursor(self):
        self.cache.save()
        before = self.path.read_bytes()
        original = self.cache.sources[SOURCE].last_refresh

        async def wait_forever(*args):
            await asyncio.Event().wait()

        with patch.object(self.crawler, "_fetch_filter_observation", side_effect=wait_forever):
            pending = asyncio.create_task(
                self.crawler._fetch_discovery_edges_on_socket(None, SOURCE, self.sem))
            await asyncio.sleep(0)
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.cache.sources[SOURCE].last_refresh, original)
        self.assertEqual(self.cache.known_edges(SOURCE), {EDGE})

    async def test_failed_auth_fetch_does_not_reuse_old_identity_edges(self):
        socket = self.Socket()

        async def auth_and_fail(ws, *args, **kwargs):
            await ws.send('["AUTH",{}]')
            raise PermissionError("auth rejected")

        with patch.object(self.crawler._dns_resolver, "prepare_connect_kwargs",
                          new=AsyncMock(return_value={})), \
             patch("nostr_relay_discovery.websockets.connect", return_value=socket), \
             patch.object(self.crawler, "_probe_on_socket", new=AsyncMock(return_value=(True, False))), \
             patch.object(self.crawler, "_fetch_filter_observation", side_effect=auth_and_fail):
            result = await self.crawler._probe_and_fetch_relay(
                SOURCE, True, False, self.sem, self.sem)
        self.assertTrue(result[0])
        self.assertEqual(result[1], set())
        self.assertIsNone(self.cache.since(SOURCE))


class SparseGraphLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_sparse_graph_churn_new_edges_and_full_audit_recovery(self):
        """Start from one seed, not a prepopulated list of every live relay."""
        root, a, b, c, d = [f"wss://{name}.example.net" for name in ("root", "a", "b", "c", "d")]
        initial = 100 * DAY
        old = 80 * DAY
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "graph.gz"

            async def crawl(now, rows, live, cache_path=None, require_load=False):
                # Actual worker pool, extraction, verification and writers.
                fixture = SimpleNamespace(
                    live=set(live), bitchat={root} & set(live), fallback=set(),
                    ignore_since=set(), old=rows, new=rows,
                    delays={url: 0 for url in (root, a, b, c, d)},
                )
                net = Network(fixture, now // DAY)
                with tempfile.TemporaryDirectory() as run_dir:
                    output = Path(run_dir) / "results.json"
                    crawler = NostrRelayDiscovery(
                        root, max_depth=3, output_file=str(output), private_key=KEY,
                        batch_size=8, fetch_concurrency=4, check_bitchat=True)
                    if cache_path:
                        crawler._graph_cache = DiscoveryGraphCache(cache_path, now)
                        loaded = crawler._graph_cache.load()
                        if require_load:
                            self.assertTrue(loaded)
                    with patch.object(crawler._dns_resolver, "prepare_connect_kwargs",
                                      side_effect=net.dns), \
                         patch("nostr_relay_discovery.websockets.connect", side_effect=net.connect), \
                         contextlib.redirect_stdout(io.StringIO()):
                        await crawler.discover_relays()
                        crawler.save_results()
                        crawler.save_graph_cache()
                    self.assertEqual(set(json.loads(output.read_text())["functioning_relays"]),
                                     crawler.functioning_relays)
                    return crawler.visited_relays, crawler.functioning_relays, crawler.bitchat_relays

            initial_rows = {
                root: [(old, (a,))], a: [(old, (c,))], c: [(old, (root,))],
            }
            cold = await crawl(initial, initial_rows, {root, a, c}, path)
            self.assertEqual(cold, ({root, a, c}, {root, a, c}, {root}))

            added = {**initial_rows, root: [(old, (a,)), (initial + 30, (b,))],
                     b: [(old, (root,))]}
            warm = await crawl(initial + 60, added, {root, a, b, c}, path, True)
            full = await crawl(initial + 60, added, {root, a, b, c})
            self.assertEqual(warm, full)
            self.assertEqual(warm[0], {root, a, b, c})

            # A disappears and its old announcement is removed. D makes a
            # backdated announcement older than the overlap. The warm graph
            # can still probe A but must not publish it as functioning.
            changed = {root: [(initial + 30, (b,)), (old, (d,))],
                       b: [(old, (root,))], d: [(old, (root,))]}
            warm = await crawl(initial + 120, changed, {root, b, d}, path, True)
            full = await crawl(initial + 120, changed, {root, b, d})
            self.assertEqual(warm, ({root, a, b}, {root, b}, {root}))
            self.assertEqual(full, ({root, b, d}, {root, b, d}, {root}))

            # At the latest, a successful seven-day full audit removes the
            # stale edge and finds the backdated one.
            audited = await crawl(initial + 7 * DAY, changed, {root, b, d}, path, True)
            self.assertEqual(audited, full)
