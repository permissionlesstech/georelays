"""Opt-in, bounded cache of observed public NIP-65 discovery edges.

The cache never stores a relay health verdict or BitChat compatibility. A
cached URL is only another candidate for the usual fresh verification pipeline.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import tempfile
import zlib
from typing import Optional, Set

from nostr_net import normalize_strict_relay_url

DAY = 86400
FULL_INTERVAL = 7 * DAY
OVERLAP = 3 * DAY
MAX_AGE = 21 * DAY
MAX_SOURCES = 5000
MAX_EDGES_PER_SOURCE = 1000
MAX_EDGES = 250_000
MAX_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_RAW_BYTES = 64 * 1024 * 1024
VERSION = 2  # Anonymous snapshots must exclude all AUTH-attempted sockets.


@dataclass
class SourceEdges:
    edges: Set[str]
    last_refresh: int
    last_full: int


def _valid_url(url: object) -> bool:
    return isinstance(url, str) and bool(url) and normalize_strict_relay_url(url) == url


class DiscoveryGraphCache:
    def __init__(self, path: Path, now: int, scope: str = "ephemeral"):
        self.path = Path(path)
        self.now = now
        self.scope = scope
        self.sources: dict[str, SourceEdges] = {}
        self.edge_count = 0

    def load(self) -> bool:
        """Load a complete validated snapshot, or leave an empty cache."""
        self.sources.clear()
        self.edge_count = 0
        try:
            if self.path.stat().st_size > MAX_COMPRESSED_BYTES:
                return False
            with gzip.open(self.path, "rb") as stream:
                raw = stream.read(MAX_RAW_BYTES + 1)
            if len(raw) > MAX_RAW_BYTES:
                return False
            body = json.loads(raw)
            if (not isinstance(body, dict) or body.get("version") != VERSION
                    or body.get("scope") != self.scope):
                return False
            rows = body.get("sources")
            if not isinstance(rows, list) or len(rows) > MAX_SOURCES:
                return False
            records: dict[str, SourceEdges] = {}
            # Validate each *distinct* URL once. Dense graphs repeat URL
            # strings across many sources, but every unique value still passes
            # the exact public URL contract before entering the frontier.
            validated: set[str] = set()

            def valid(url: object) -> bool:
                if not isinstance(url, str):
                    return False
                if url not in validated:
                    if not _valid_url(url):
                        return False
                    validated.add(url)
                return True
            # Count decoded edges even when the corresponding record is stale.
            decoded_edges = 0
            for row in rows:
                if not isinstance(row, list) or len(row) != 4:
                    return False
                source, refresh, full, edges = row
                if not valid(source) or source in records:
                    return False
                if type(refresh) is not int or type(full) is not int:
                    return False
                if not 0 <= full <= refresh <= self.now:
                    return False
                if not isinstance(edges, list) or len(edges) > MAX_EDGES_PER_SOURCE:
                    return False
                decoded_edges += len(edges)
                if decoded_edges > MAX_EDGES:
                    return False
                if any(not valid(edge) for edge in edges):
                    return False
                edge_set = set(edges)
                if len(edge_set) != len(edges) or not edge_set:
                    return False
                records[source] = SourceEdges(edge_set, refresh, full)
            self.sources = {
                source: record for source, record in records.items()
                if self.now - record.last_full <= MAX_AGE
            }
            self.edge_count = sum(len(record.edges) for record in self.sources.values())
            return True
        except (OSError, EOFError, ValueError, TypeError, RecursionError, zlib.error):
            return False

    def since(self, source: str) -> Optional[int]:
        """A staggered full refresh, or an inclusive overlapping delta cursor."""
        record = self.sources.get(source)
        if record is None or self.now - record.last_full >= FULL_INTERVAL:
            return None
        # Stable day slots avoid synchronizing all the full audits after a
        # cold crawl. At most one full refresh per source per UTC day.
        slot = int.from_bytes(hashlib.blake2s(source.encode(), digest_size=4).digest(), "big") % 7
        if self.now // DAY > record.last_full // DAY and self.now // DAY % 7 == slot:
            return None
        return max(0, record.last_refresh - OVERLAP)

    def known_edges(self, source: str) -> Set[str]:
        record = self.sources.get(source)
        if record is None or self.now - record.last_full > MAX_AGE:
            return set()
        return set(record.edges)

    def forget(self, source: str) -> None:
        record = self.sources.pop(source, None)
        if record is not None:
            self.edge_count -= len(record.edges)

    def observe(
        self, source: str, edges: Set[str], *, full: bool, complete: bool
    ) -> Set[str]:
        """Merge observations and return candidates for *fresh* verification.

        Only a complete full NIP-65 response establishes a cache record.
        Incomplete responses do not advance a cursor or evict previous edges.
        A complete full refresh replaces, rather than grows, the edge set.
        """
        old = self.sources.get(source)
        known = self.known_edges(source)
        combined = set(edges) if full and complete else known | edges
        if not complete:
            # Use newly observed edges this run, but do not advance or mutate
            # persisted state when the relay did not finish the response.
            return combined
        if not combined:
            self.forget(source)
            return combined
        if not full and old is None:
            return combined
        previous_size = len(old.edges) if old else 0
        if (
            not _valid_url(source)
            or len(combined) > MAX_EDGES_PER_SOURCE
            or self.edge_count - previous_size + len(combined) > MAX_EDGES
            or (old is None and len(self.sources) >= MAX_SOURCES)
        ):
            # An overflowing source must become a full-crawl source rather
            # than silently losing observed candidates to fit the cache.
            self.forget(source)
            return combined
        self.sources[source] = SourceEdges(
            combined, self.now, self.now if full else old.last_full
        )
        self.edge_count += len(combined) - previous_size
        return combined.copy()

    def save(self) -> None:
        """Replace a gzip snapshot only after a successful, bounded write."""
        body = {
            "version": VERSION,
            "scope": self.scope,
            "sources": [
                [source, record.last_refresh, record.last_full, sorted(record.edges)]
                for source, record in sorted(self.sources.items())
                if self.now - record.last_full <= MAX_AGE
            ],
        }
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_RAW_BYTES:
            raise ValueError("graph cache exceeds uncompressed size limit")
        compressed = gzip.compress(raw, compresslevel=6, mtime=0)
        if len(compressed) > MAX_COMPRESSED_BYTES:
            raise ValueError("graph cache exceeds compressed size limit")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".relay-graph-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(compressed)
                output.flush()
                os.fsync(output.fileno())
            os.replace(name, self.path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
