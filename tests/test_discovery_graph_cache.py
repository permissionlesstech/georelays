import asyncio
import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from discovery_graph_cache import DAY, DiscoveryGraphCache
from nostr_relay_discovery import FetchObservation, NostrRelayDiscovery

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
                self.path.write_bytes(gzip.compress(json.dumps({"version": 1, "scope": "ephemeral", "sources": [
                    [SOURCE, now, now, [bad]]
                ]}).encode()))
                cache = DiscoveryGraphCache(self.path, now)
                self.assertFalse(cache.load())
                self.assertIsNone(cache.since(SOURCE))
        self.path.write_bytes(gzip.compress(json.dumps({"version": 1, "scope": "ephemeral", "sources": [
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

        event = {"kind": 10002, "tags": [["r", EDGE]]}
        with patch.object(self.crawler, "generate_subscription_id", return_value="sub"):
            result = await self.crawler._fetch_filter_observation(Socket([["EVENT", "sub", event], ["EOSE", "sub"]]), SOURCE, {"limit": 2}, (10002,))
            self.assertTrue(result.complete)
            result = await self.crawler._fetch_filter_observation(Socket([["EVENT", "sub", event]]), SOURCE, {"limit": 1}, (10002,))
            self.assertFalse(result.complete)
