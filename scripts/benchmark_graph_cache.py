"""Reproduce a full-size graph-cache experiment without external network I/O.

Both arms use the repository's real BFS worker pool, protocol checks, extraction
and result writers. The graph and connection latency are synthetic. This is not
a live-network benchmark, and it never probes or writes to public relays.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import Counter
import contextlib
import hashlib
import io
import json
import logging
from pathlib import Path
import random
import statistics
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import websockets
from discovery_graph_cache import DAY, DiscoveryGraphCache
from nostr_relay_discovery import NostrRelayDiscovery


class Fixture:
    def __init__(self, n, seed=26):
        rng = random.Random(seed)
        self.urls = [f"wss://relay-{i}.example.net" for i in range(n)]
        alive = round(n * 1127 / 3749)
        self.live = set(self.urls[:alive])
        self.bitchat = set(self.urls[:round(alive * 359 / 1127)])
        self.fallback = set(rng.sample(sorted(self.live), round(alive * .06)))
        self.ignore_since = set(rng.sample(sorted(self.live), round(alive * .08)))
        self.old, self.new = {}, {}
        self.delays = {url: rng.uniform(.008, .018) for url in self.urls}
        for source in sorted(self.live):
            pool = rng.sample(self.urls, min(210, n))
            events = [(60 * DAY, tuple(rng.sample(pool, 2))) for _ in range(25 if source in self.fallback else 123)]
            self.old[source] = events
            changed = list(events)
            for _ in range(5):
                changed[rng.randrange(len(changed))] = (101 * DAY, tuple(rng.sample(self.urls, 2)))
            self.new[source] = changed


class Socket:
    def __init__(self, net, url):
        self.net, self.url = net, url
        self.queue = asyncio.Queue()
        self.tasks = set()

    async def recv(self):
        return await self.queue.get()

    def schedule(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def later(self, delay, msg):
        await asyncio.sleep(delay)
        await self.queue.put(json.dumps(msg, separators=(",", ":")))

    async def send(self, raw):
        msg = json.loads(raw)
        op = msg[0]
        self.net.count[op] += 1
        if op == "EVENT":
            self.schedule(self.later(.012, ["OK", msg[1]["id"], self.url in self.net.fixture.bitchat, ""]))
        elif op == "REQ":
            sid, flt = msg[1], msg[2]
            kind = flt["kinds"][0]
            if kind == 1:
                self.schedule(self.later(.005, ["EOSE", sid]))
            elif kind == 20000:
                self.schedule(self.later(.009, ["EOSE", sid]))
            else:
                self.net.count[f"fetch_{kind}"] += 1
                rows = self.net.rows[self.url]
                if kind == 10002 and self.url in self.net.fixture.fallback:
                    rows = []
                if "since" in flt and self.url not in self.net.fixture.ignore_since:
                    rows = [row for row in rows if row[0] >= flt["since"]]
                    self.net.count["delta_queries"] += 1
                rows = rows[:flt["limit"]]

                async def stream():
                    await asyncio.sleep(self.net.fixture.delays[self.url])
                    for i, (stamp, targets) in enumerate(rows):
                        blob = json.dumps(["EVENT", sid, {"kind": kind, "created_at": stamp,
                                                           "tags": [["r", url] for url in targets]}], separators=(",", ":"))
                        self.net.count["discovery_frames"] += 1
                        self.net.count["discovery_bytes"] += len(blob.encode())
                        await self.queue.put(blob)
                        if i % 24 == 23:
                            await asyncio.sleep(.001)
                    await self.queue.put(json.dumps(["EOSE", sid]))
                self.schedule(stream())

    async def close(self):
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*list(self.tasks), return_exceptions=True)


class Network:
    def __init__(self, fixture, day):
        self.fixture = fixture
        self.rows = fixture.old if day == 100 else fixture.new
        self.count = Counter()

    async def dns(self, url, **kwargs):
        self.count["dns"] += 1
        await asyncio.sleep(.001)
        return {}

    def connect(self, url, **kwargs):
        net = self

        class Context:
            async def __aenter__(self):
                net.count["connect"] += 1
                await asyncio.sleep(.003 if url in net.fixture.live else .009)
                if url not in net.fixture.live:
                    raise OSError("synthetic unreachable relay")
                self.socket = Socket(net, url)
                return self.socket

            async def __aexit__(self, *exc):
                await self.socket.close()
        return Context()


async def crawl(fixture, day, cache_path=None, require_cache=False):
    net = Network(fixture, day)
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) / "results.json"
        output.write_text(json.dumps({"functioning_relays": sorted(fixture.live)}))
        started = time.perf_counter()
        crawler = NostrRelayDiscovery(fixture.urls[0], output_file=str(output),
                                        private_key="02".zfill(64), batch_size=250,
                                        fetch_concurrency=48, dns_concurrency=24,
                                        connection_timeout=4, fetch_timeout=4,
                                        idle_timeout=3, bitchat_timeout=4, check_bitchat=True)
        if cache_path is not None:
            # Explicit synthetic clock, so overlap and audit slots use the same
            # time units as the synthetic event timestamps.
            crawler._graph_cache = DiscoveryGraphCache(cache_path, day * DAY)
            loaded = crawler._graph_cache.load()
            if require_cache:
                assert loaded
        with patch.object(crawler._dns_resolver, "prepare_connect_kwargs", side_effect=net.dns), \
             patch.object(websockets, "connect", side_effect=net.connect), \
             contextlib.redirect_stdout(io.StringIO()):
            await crawler.discover_relays()
            crawler.save_results()
            crawler.save_graph_cache()
        elapsed = time.perf_counter() - started
        assert crawler.functioning_relays == fixture.live
        assert crawler.bitchat_relays == fixture.bitchat
        def digest(urls):
            return hashlib.sha256("\n".join(sorted(urls)).encode()).hexdigest()

        return {"seconds_including_state": elapsed, "functioning": len(crawler.functioning_relays),
                "bitchat": len(crawler.bitchat_relays), "visited": len(crawler.visited_relays),
                "visited_sha256": digest(crawler.visited_relays),
                "functioning_sha256": digest(crawler.functioning_relays),
                "bitchat_sha256": digest(crawler.bitchat_relays),
                **dict(net.count)}


async def benchmark(n, reps):
    fixture = Fixture(n)
    logging.disable(logging.CRITICAL)
    runs = []
    with tempfile.TemporaryDirectory() as temp:
        cold_file = Path(temp) / "cold.json.gz"
        cold = await crawl(fixture, 100, cold_file)
        snapshot = cold_file.read_bytes()
        warm = Path(temp) / "warm.json.gz"
        for i in range(reps):
            result = {}
            for mode in ("full", "incremental") if i % 2 == 0 else ("incremental", "full"):
                if mode == "incremental":
                    warm.write_bytes(snapshot)
                result[mode] = await crawl(fixture, 101, warm if mode == "incremental" else None, mode == "incremental")
            for key in ("visited", "functioning", "bitchat", "dns", "connect", "EVENT",
                        "visited_sha256", "functioning_sha256", "bitchat_sha256"):
                assert result["full"][key] == result["incremental"][key], (key, result)
            runs.append(result)
    summary = {mode: {key: statistics.median(row[mode][key] for row in runs)
                      for key in ("seconds_including_state", "discovery_frames",
                                  "discovery_bytes", "functioning", "bitchat", "connect", "EVENT")}
               for mode in ("full", "incremental")}
    return {"candidates": n, "repetitions": reps, "compressed_cache_bytes": len(snapshot),
            "cold": cold, "summary": summary, "runs": runs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidates", type=int, default=3749)
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args()
    if args.candidates < 10 or args.repetitions < 1:
        parser.error("at least 10 candidates and one repetition required")
    print(json.dumps(asyncio.run(benchmark(args.candidates, args.repetitions)), indent=2))
