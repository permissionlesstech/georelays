#!/usr/bin/env python3
"""
Nostr Relay Discovery Tool

This tool discovers Nostr relays by performing breadth-first search through
relay lists (kind 10002) and follow lists (kind 3) to build a network map.
"""

import argparse
import asyncio
import base64
from collections import deque
from pathlib import Path
from dataclasses import dataclass, field
import heapq
import hashlib
import json
import logging
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from embit import ec
import websockets
import websockets.exceptions

from discovery_graph_cache import DiscoveryGraphCache

from nostr_net import (
    AsyncDNSResolver,
    NostrSigner,
    compact_json,
    create_shared_ssl_context,
    dns_executor_scope,
    is_valid_public_dns_hostname,
    load_nostr_private_key,
    normalize_strict_relay_url,
    safe_concurrency,
    sanitize_log_text,
    verify_bitchat_on_websocket,
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Save progress every N relays processed (throttled by time)
SAVE_POINT = 50
DEFAULT_CONCURRENCY = 250
DEFAULT_FETCH_CONCURRENCY = 48
DEFAULT_KIND3_FALLBACK_CONCURRENCY = 15
DEFAULT_DNS_CONCURRENCY = 24
DEFAULT_FETCH_TIMEOUT = 10.0
DEFAULT_IDLE_TIMEOUT = 3.0
DEFAULT_CLOSE_TIMEOUT = 0.5
DEFAULT_BITCHAT_TIMEOUT = 4.5
DEFAULT_SAVE_INTERVAL = 5.0
NIP65_FALLBACK_THRESHOLD = 1

_RELAY_URL_PATTERN = re.compile(
    r"^wss?://[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?(?::[0-9]{1,5})?/?\Z"
)
_NORMALIZE_WSS_PATTERN = re.compile(
    r"^(wss://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?)/?\Z"
)


@dataclass
class FetchObservation:
    events: List[Dict]
    complete: bool


class _AuthTrackingSocket:
    """Track NIP-42 attempts across probe, BitChat check and graph queries.

    Only anonymous-cache sockets need this wrapper. An AUTH sent on the
    socket can change which graph events are visible to an ephemeral key.
    """

    def __init__(self, websocket):
        self.websocket = websocket
        self.auth_attempted = False

    async def send(self, message):
        if isinstance(message, str) and message.startswith('["AUTH",'):
            self.auth_attempted = True
        return await self.websocket.send(message)

    async def recv(self):
        return await self.websocket.recv()


@dataclass
class RelayDiscoveryStats:
    """Statistics for the relay discovery process"""

    total_relays_found: int = 0
    functioning_relays: int = 0
    events_processed: int = 0
    existing_relays_verified: int = 0
    existing_relays_failed: int = 0
    bitchat_relays: int = 0
    start_time: float = field(default_factory=time.time)

    def print_stats(self):
        """Print current statistics"""
        elapsed = time.time() - self.start_time
        print("\n=== Discovery Statistics ===")
        print(f"Elapsed time: {elapsed:.2f} seconds")
        print(f"Total relays found: {self.total_relays_found}")
        print(f"Functioning relays: {self.functioning_relays}")
        print(f"Events processed: {self.events_processed}")
        if self.existing_relays_verified > 0 or self.existing_relays_failed > 0:
            print(f"Existing relays verified: {self.existing_relays_verified}")
            print(
                f"Existing relays failed verification: {self.existing_relays_failed}"
            )
        if self.bitchat_relays > 0:
            print(f"BitChat-compatible relays: {self.bitchat_relays}")
        total_checked = max(
            1,
            self.total_relays_found
            + self.existing_relays_verified
            + self.existing_relays_failed,
        )
        print(f"Success rate: {(self.functioning_relays / total_checked * 100):.1f}%")


class NostrRelayDiscovery:
    """Nostr relay discovery tool using async worker-pool BFS."""

    def __init__(
        self,
        initial_relay: str,
        max_depth: int = 3,
        connection_timeout: int = 5,
        output_file: str = "relay_discovery_results.json",
        save_point: int = SAVE_POINT,
        batch_size: int = DEFAULT_CONCURRENCY,
        private_key: Optional[str] = None,
        *,
        fetch_concurrency: Optional[int] = None,
        dns_concurrency: int = DEFAULT_DNS_CONCURRENCY,
        fetch_timeout: float = DEFAULT_FETCH_TIMEOUT,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        close_timeout: float = DEFAULT_CLOSE_TIMEOUT,
        check_bitchat: bool = False,
        bitchat_output_file: Optional[str] = None,
        bitchat_timeout: float = DEFAULT_BITCHAT_TIMEOUT,
        prefer_nip65: bool = True,
        save_interval: float = DEFAULT_SAVE_INTERVAL,
        allow_private_ips: bool = False,
        graph_cache_file: Optional[str] = None,
    ):
        self.initial_relay = initial_relay
        self.max_depth = max_depth
        self.connection_timeout = connection_timeout
        self.output_file = output_file
        self.save_point = max(1, int(save_point))
        self.batch_size = safe_concurrency(batch_size)
        self.fetch_concurrency = max(
            1,
            min(
                self.batch_size,
                DEFAULT_FETCH_CONCURRENCY
                if fetch_concurrency is None
                else int(fetch_concurrency),
            ),
        )
        self.dns_concurrency = max(1, int(dns_concurrency))
        self.fetch_timeout = float(fetch_timeout)
        self.idle_timeout = float(idle_timeout)
        self.close_timeout = float(close_timeout)
        self.check_bitchat = bool(check_bitchat or bitchat_output_file)
        self.bitchat_output_file = bitchat_output_file
        self.bitchat_timeout = float(bitchat_timeout)
        self.prefer_nip65 = bool(prefer_nip65)
        self.save_interval = float(save_interval)
        self.allow_private_ips = bool(allow_private_ips)

        self.private_key = self._load_private_key(private_key)
        self._graph_cache: Optional[DiscoveryGraphCache] = None
        if graph_cache_file is not None:
            if allow_private_ips or not prefer_nip65:
                raise ValueError("graph cache requires strict public NIP-65 discovery")
            cache_path = Path(graph_cache_file).resolve()
            outputs = [Path(output_file).resolve()]
            if bitchat_output_file:
                outputs.append(Path(bitchat_output_file).resolve())
            if cache_path in outputs:
                raise ValueError("graph cache must not overwrite a relay output")
            # Avoid sharing observed edges across different explicitly supplied
            # authentication identities. No key material is stored. Ephemeral
            # keys use a stable anonymous scope for the normal public crawl.
            scope = (hashlib.sha256(self.private_key.xonly()).hexdigest()
                     if private_key else "ephemeral")
            self._graph_cache = DiscoveryGraphCache(cache_path, int(time.time()), scope)
            if self._graph_cache.load():
                logger.info("Loaded discovery graph cache for %d sources", len(self._graph_cache.sources))
            else:
                logger.info("No valid discovery graph cache; starting with full crawl")

        self._signer = NostrSigner(self.private_key)
        self._ssl_context = create_shared_ssl_context()
        self._dns_resolver = AsyncDNSResolver(
            dns_concurrency=self.dns_concurrency,
            ipv4_timeout=min(2.0, float(self.connection_timeout)),
            allow_private_ips=self.allow_private_ips,
        )

        # Discovery state
        self.to_visit: deque = deque()
        self.to_visit_set: Set[str] = set()
        self.visited_relays: Set[str] = set()
        self.fetched_relays: Set[str] = set()
        self.functioning_relays: Set[str] = set()
        self.bitchat_relays: Set[str] = set()
        self._bitchat_checked: Set[str] = set()
        self._existing_relays: Set[str] = set()

        # Persistent URL validation/normalization cache across all events
        self._url_norm_cache: Dict[str, str] = {}

        # Statistics
        self.stats = RelayDiscoveryStats()

        # Compiled regex for validating relay URLs (kept as attribute for compatibility)
        self.relay_url_pattern = _RELAY_URL_PATTERN

    def is_valid_relay_url(self, url: str) -> bool:
        """Validate if a URL satisfies the strict GeoRelays/BitChat relay URL contract."""
        return bool(
            normalize_strict_relay_url(url, allow_private=self.allow_private_ips)
        )

    def normalize_relay_url(self, url: str) -> str:
        """Validate and normalize relay URL (lowercase, drop trailing slash and default port).

        wss://host and wss://host:443 are the same relay. Keeping both lets
        bitchat spend two of the five nearest-geohash slots on one server.
        """
        normalized = normalize_strict_relay_url(
            url, allow_private=self.allow_private_ips
        )
        if normalized:
            logger.debug("matched url: %s", normalized)
        return normalized

    @staticmethod
    def _is_public_routable_host(url: str) -> bool:
        """Return True iff the URL's hostname is a public RFC 1123 DNS hostname."""
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            return False
        return is_valid_public_dns_hostname(host)

    def _validate_and_normalize_cached(self, raw: Any) -> str:
        """Fast cached strict URL validation + normalization for untrusted event tags."""
        if not raw or not isinstance(raw, str):
            return ""
        cached = self._url_norm_cache.get(raw)
        if cached is not None:
            return cached

        # Cheap prefix rejection before full parsing (eliminates >95% of p-tags)
        stripped = raw.strip(" \t\r\n")
        if len(stripped) < 9 or (
            not stripped.startswith(("wss://", "WSS://", "Wss://"))
            and not stripped.lower().startswith("wss://")
        ):
            self._url_norm_cache[raw] = ""
            return ""

        # Scraped remote tags are NEVER permitted to target private/local hosts.
        result = normalize_strict_relay_url(stripped, allow_private=False)
        self._url_norm_cache[raw] = result
        return result

    def generate_subscription_id(self) -> str:
        """Generate a random subscription ID using 16 random bytes encoded as base64"""
        random_bytes = secrets.token_bytes(16)
        return base64.b64encode(random_bytes).decode()

    @staticmethod
    def _load_private_key(private_key_hex: Optional[str]) -> ec.PrivateKey:
        """Load a configured Nostr secret or generate an ephemeral discovery key."""
        return load_nostr_private_key(private_key_hex, arg_name="--private-key")

    def build_auth_event(self, relay_url: str, challenge: str) -> Dict:
        """Build and sign a NIP-42 kind 22242 authentication event."""
        return self._signer.build_auth_event(
            relay_url, challenge, created_at=int(time.time())
        )

    async def _receive_with_auth_state(
        self, websocket, relay_url: str, timeout: float, request_message=None
    ) -> Tuple[Any, bool]:
        """Receive one application message, completing NIP-42 if challenged.

        Returns ``(data, authenticated_during_call)``.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        did_auth = False

        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError

            response = await asyncio.wait_for(websocket.recv(), timeout=remaining)
            data = json.loads(response)

            if not isinstance(data, list) or not data:
                return data, did_auth

            if data[0] != "AUTH":
                return data, did_auth

            if len(data) < 2 or not isinstance(data[1], str):
                raise ValueError("relay sent a malformed NIP-42 AUTH challenge")

            auth_event = self.build_auth_event(relay_url, data[1])
            await websocket.send(compact_json(["AUTH", auth_event]))
            logger.debug("Sent NIP-42 AUTH response to %s", relay_url)

            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                auth_response = json.loads(
                    await asyncio.wait_for(websocket.recv(), timeout=remaining)
                )
                if (
                    isinstance(auth_response, list)
                    and len(auth_response) >= 3
                    and auth_response[0] == "OK"
                    and auth_response[1] == auth_event["id"]
                ):
                    if auth_response[2] is not True:
                        reason = (
                            auth_response[3]
                            if len(auth_response) > 3
                            else "authentication rejected"
                        )
                        raise PermissionError(
                            f"NIP-42 authentication failed: {reason}"
                        )
                    did_auth = True
                    break

            logger.debug("NIP-42 authentication succeeded with %s", relay_url)
            if request_message is not None:
                await websocket.send(compact_json(request_message))
                logger.debug(
                    "Resent request after NIP-42 authentication: %s", relay_url
                )

    async def receive_with_auth(
        self, websocket, relay_url: str, timeout: float, request_message=None
    ):
        """Receive one application message, completing NIP-42 if challenged.

        Some relays reject the request that triggered authentication before
        processing the AUTH response. When ``request_message`` is supplied, it
        is sent again after authentication succeeds.
        """
        data, _ = await self._receive_with_auth_state(
            websocket, relay_url, timeout, request_message
        )
        return data

    async def _probe_on_socket(
        self, websocket, relay_url: str
    ) -> Tuple[bool, bool]:
        """Validate Nostr protocol responsiveness on an already-open WebSocket.

        Returns ``(is_functioning, authenticated_on_socket)``.
        """
        subscription_id = self.generate_subscription_id()
        req_msg = ["REQ", subscription_id, {"kinds": [1], "limit": 1}]
        await websocket.send(compact_json(req_msg))

        loop = asyncio.get_running_loop()
        deadline = loop.time() + float(self.connection_timeout)
        did_auth = False

        while True:
            try:
                data, authed_now = await self._receive_with_auth_state(
                    websocket, relay_url, deadline - loop.time(), req_msg
                )
            except asyncio.TimeoutError:
                logger.debug("Timeout waiting for response from %s", relay_url)
                return False, did_auth
            did_auth = did_auth or authed_now

            if not isinstance(data, list) or len(data) < 2:
                logger.debug("Invalid Nostr message format from %s", relay_url)
                return False, did_auth

            message_type = data[0]

            # NOTICE carries free text instead of a subscription ID, and a relay
            # may send one (e.g. a greeting) before answering the REQ.
            if message_type == "NOTICE":
                logger.debug(
                    "Received NOTICE from %s: %s",
                    sanitize_log_text(relay_url),
                    sanitize_log_text(data[1]),
                )
                continue

            if data[1] != subscription_id:
                continue

            if message_type in ("EVENT", "EOSE"):
                await websocket.send(compact_json(["CLOSE", subscription_id]))
                return True, did_auth

            # The AUTH challenge can follow the rejection; the REQ is resent
            # once authentication succeeds.
            if (
                message_type == "CLOSED"
                and not did_auth
                and len(data) > 2
                and str(data[2]).startswith("auth-required:")
            ):
                continue

            logger.debug(
                "Unexpected message type from %s: %s",
                sanitize_log_text(relay_url),
                sanitize_log_text(message_type),
            )
            return False, did_auth

    async def _fetch_filter_on_socket(
        self,
        websocket,
        relay_url: str,
        filter_req: Dict[str, Any],
        allowed_kinds: Tuple[int, ...],
        *,
        overall_timeout: Optional[float] = None,
        idle_timeout: Optional[float] = None,
    ) -> List[Dict]:
        """Fetch events matching ``filter_req`` on an already-open WebSocket."""
        return (await self._fetch_filter_observation(
            websocket, relay_url, filter_req, allowed_kinds,
            overall_timeout=overall_timeout, idle_timeout=idle_timeout,
        )).events

    async def _fetch_filter_observation(
        self,
        websocket,
        relay_url: str,
        filter_req: Dict[str, Any],
        allowed_kinds: Tuple[int, ...],
        *,
        overall_timeout: Optional[float] = None,
        idle_timeout: Optional[float] = None,
    ) -> FetchObservation:
        """Retain whether the matching subscription reached EOSE before its limit."""
        events: List[Dict] = []
        complete = False
        reliable = True
        limit = int(filter_req.get("limit", 300))
        subscription_id = self.generate_subscription_id()
        req_msg = ["REQ", subscription_id, filter_req]
        await websocket.send(compact_json(req_msg))

        loop = asyncio.get_running_loop()
        total_budget = (
            self.fetch_timeout if overall_timeout is None else float(overall_timeout)
        )
        idle_budget = (
            self.idle_timeout if idle_timeout is None else float(idle_timeout)
        )
        deadline = loop.time() + total_budget

        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            step_timeout = min(idle_budget, remaining)
            try:
                data, did_auth = await self._receive_with_auth_state(
                    websocket, relay_url, step_timeout, req_msg
                )
                # Authentication can consume interleaved frames; do not advance
                # a graph cursor from such a response.
                reliable = reliable and not did_auth
            except asyncio.TimeoutError:
                # Relay stopped streaming without EOSE; do not stall up to 30s.
                break
            except (json.JSONDecodeError, ValueError) as exc:
                logger.debug("Failed to parse message from %s: %s", relay_url, exc)
                reliable = False
                continue

            if not isinstance(data, list) or len(data) < 2:
                reliable = False
                continue

            msg_type = data[0]
            if msg_type == "EVENT" and data[1] == subscription_id:
                event = data[2] if len(data) >= 3 else None
                if isinstance(event, dict) and event.get("kind") in allowed_kinds:
                    events.append(event)
                    if self._graph_cache is not None:
                        # Malformed event payloads must not move a persistent
                        # cursor. Keep the baseline extraction behavior.
                        tags = event.get("tags")
                        stamp = event.get("created_at")
                        if (type(stamp) is not int or stamp < 0
                                or not isinstance(tags, list)
                                or any(not isinstance(tag, list) for tag in tags)):
                            reliable = False
                    if len(events) >= limit:
                        break
                else:
                    reliable = False
            elif msg_type == "EOSE" and data[1] == subscription_id:
                complete = reliable
                break
            elif msg_type == "CLOSED" and data[1] == subscription_id:
                # Subscription permanently closed (AUTH retries already handled)
                break

        try:
            await websocket.send(compact_json(["CLOSE", subscription_id]))
        except Exception:
            pass

        return FetchObservation(events, complete)

    async def _fetch_discovery_events_on_socket(
        self,
        websocket,
        relay_url: str,
        *,
        kind3_sem: Optional[asyncio.Semaphore] = None,
    ) -> List[Dict]:
        """Fetch discovery events on an open WebSocket.

        By default (``prefer_nip65=True``), queries compact NIP-65 relay lists
        (kind 10002) first — ~8x less bandwidth and higher unique relay yield —
        and falls back to follow lists (kind 3) only when a relay has fewer than
        ``NIP65_FALLBACK_THRESHOLD`` kind 10002 events.
        """
        if not self.prefer_nip65:
            return await self._fetch_filter_on_socket(
                websocket,
                relay_url,
                {"kinds": [3, 10002], "limit": 300},
                (3, 10002),
            )

        events = await self._fetch_filter_on_socket(
            websocket,
            relay_url,
            {"kinds": [10002], "limit": 300},
            (10002,),
        )
        if len(events) < NIP65_FALLBACK_THRESHOLD:
            if kind3_sem is not None:
                async with kind3_sem:
                    fallback_events = await self._fetch_filter_on_socket(
                        websocket,
                        relay_url,
                        {"kinds": [3], "limit": 30},
                        (3,),
                        overall_timeout=min(self.fetch_timeout, 6.0),
                        idle_timeout=min(self.idle_timeout, 2.0),
                    )
            else:
                fallback_events = await self._fetch_filter_on_socket(
                    websocket,
                    relay_url,
                    {"kinds": [3], "limit": 30},
                    (3,),
                    overall_timeout=min(self.fetch_timeout, 6.0),
                    idle_timeout=min(self.idle_timeout, 2.0),
                )
            events.extend(fallback_events)
        return events

    async def _fetch_discovery_edges_on_socket(
        self, websocket, relay_url: str, kind3_sem: asyncio.Semaphore
    ) -> Set[str]:
        cache = self._graph_cache
        if cache is None or self._anonymous_auth_attempted(websocket):
            if cache is not None:
                cache.forget(relay_url)
            events = await self._fetch_discovery_events_on_socket(
                websocket, relay_url, kind3_sem=kind3_sem
            )
            return self.extract_relays_from_events(events)

        since = cache.since(relay_url)
        request = {"kinds": [10002], "limit": 300}
        if since is not None:
            request["since"] = since
        observed = await self._fetch_filter_observation(
            websocket, relay_url, request, (10002,)
        )
        if self._anonymous_auth_attempted(websocket):
            # AUTH during a delta may change the observed view. Do not mix
            # that view with a prior ephemeral identity; perform a full query
            # on the current socket and keep the source out of the cache.
            cache.forget(relay_url)
            events = await self._fetch_discovery_events_on_socket(
                websocket, relay_url, kind3_sem=kind3_sem
            )
            return self.extract_relays_from_events(events)
        edges = self.extract_relays_from_events(observed.events)
        full = since is None

        # An empty delta is not evidence that the relay lacks NIP-65 lists.
        # Preserve the existing full-query kind-3 fallback only for full scans.
        if full and len(observed.events) < NIP65_FALLBACK_THRESHOLD:
            if observed.complete:
                cache.forget(relay_url)
            async with kind3_sem:
                fallback = await self._fetch_filter_on_socket(
                    websocket, relay_url, {"kinds": [3], "limit": 30}, (3,),
                    overall_timeout=min(self.fetch_timeout, 6.0),
                    idle_timeout=min(self.idle_timeout, 2.0),
                )
            if self._anonymous_auth_attempted(websocket):
                cache.forget(relay_url)
            return edges | self.extract_relays_from_events(fallback) | cache.known_edges(relay_url)
        return cache.observe(relay_url, edges, full=full, complete=observed.complete)

    @staticmethod
    def _anonymous_auth_attempted(websocket) -> bool:
        return isinstance(websocket, _AuthTrackingSocket) and websocket.auth_attempted

    def _cached_edges_after_failure(self, websocket, relay_url: str) -> Set[str]:
        cache = self._graph_cache
        if cache is None:
            return set()
        if self._anonymous_auth_attempted(websocket):
            cache.forget(relay_url)
            return set()
        return cache.known_edges(relay_url)

    def save_graph_cache(self) -> None:
        """Persist only after a completed discovery and successful output write."""
        if self._graph_cache is not None:
            try:
                self._graph_cache.save()
            except (OSError, ValueError) as exc:
                logger.warning("Unable to save discovery graph cache: %s", exc)

    async def test_relay_connection(self, relay_url: str) -> bool:
        """Test if a relay is functioning by attempting to connect and validate Nostr protocol responses"""
        try:
            logger.debug("Testing connection to %s", relay_url)
            connect_kwargs = await self._dns_resolver.prepare_connect_kwargs(
                relay_url,
                ssl_context=self._ssl_context,
                open_timeout=float(self.connection_timeout),
                close_timeout=self.close_timeout,
            )
            if connect_kwargs is None:
                return False

            async with websockets.connect(relay_url, **connect_kwargs) as websocket:
                is_ok, _ = await self._probe_on_socket(websocket, relay_url)
                return is_ok
        except Exception as exc:
            logger.debug("Failed to connect to %s: %s", relay_url, exc)
            return False

    async def test_relays_connections(self, relay_urls: List[str]) -> Dict[str, bool]:
        """Test multiple relays concurrently and return a dict of relay_url -> functioning status"""
        if not relay_urls:
            return {}

        logger.info("Testing %d relays concurrently", len(relay_urls))
        sem = asyncio.Semaphore(self.batch_size)

        async def _bounded_test(url: str) -> Tuple[str, bool]:
            async with sem:
                return url, await self.test_relay_connection(url)

        pairs = await asyncio.gather(*(_bounded_test(u) for u in relay_urls))
        results = dict(pairs)
        functioning_count = sum(1 for status in results.values() if status)
        logger.info(
            "Batch test completed: %d/%d relays functioning",
            functioning_count,
            len(relay_urls),
        )
        return results

    async def fetch_events(self, relay_url: str) -> List[Dict]:
        """Fetch kind 10002 (NIP-65) and/or kind 3 (follow list) events from a relay"""
        follow_events: List[Dict] = []
        try:
            logger.debug("Fetching discovery events from %s", relay_url)
            connect_kwargs = await self._dns_resolver.prepare_connect_kwargs(
                relay_url,
                ssl_context=self._ssl_context,
                open_timeout=float(self.connection_timeout),
                close_timeout=self.close_timeout,
            )
            if connect_kwargs is None:
                return []

            async with websockets.connect(relay_url, **connect_kwargs) as websocket:
                follow_events = await self._fetch_discovery_events_on_socket(
                    websocket, relay_url
                )
        except Exception as exc:
            logger.debug("Error fetching discovery events from %s: %s", relay_url, exc)

        logger.debug("Collected %d events from %s", len(follow_events), relay_url)
        return follow_events

    async def fetch_events_from_relays(
        self, relay_urls: List[str]
    ) -> Dict[str, List[Dict]]:
        """Fetch events from multiple relays concurrently and return a dict of relay_url -> events"""
        if not relay_urls:
            return {}

        logger.info("Fetching events from %d relays concurrently", len(relay_urls))
        sem = asyncio.Semaphore(self.fetch_concurrency)

        async def _bounded_fetch(url: str) -> Tuple[str, List[Dict]]:
            async with sem:
                return url, await self.fetch_events(url)

        pairs = await asyncio.gather(*(_bounded_fetch(u) for u in relay_urls))
        results = dict(pairs)
        total_events = sum(len(events) for events in results.values())
        logger.info(
            "Batch fetch completed: %d total events from %d relays",
            total_events,
            len(relay_urls),
        )
        return results

    def extract_relays_from_events(self, events: List[Dict]) -> Set[str]:
        """Extract normalized relay URLs from follow list and relay list events."""
        relay_urls: Set[str] = set()
        validate_and_norm = self._validate_and_normalize_cached
        events_count = 0

        for event in events:
            events_count += 1
            tags = event.get("tags")
            if not tags:
                continue

            for tag in tags:
                if not isinstance(tag, list):
                    continue
                tag_len = len(tag)
                if tag_len < 2:
                    continue

                tag_key = tag[0]
                if tag_key == "r":
                    normalized = validate_and_norm(tag[1])
                    if normalized:
                        relay_urls.add(normalized)
                elif tag_key == "p" and tag_len >= 3:
                    normalized = validate_and_norm(tag[2])
                    if normalized:
                        relay_urls.add(normalized)

        self.stats.events_processed += events_count
        return relay_urls

    def _enqueue_initial_relay(self) -> None:
        normalized = self.normalize_relay_url(self.initial_relay) or self.initial_relay
        if normalized not in self.to_visit_set:
            self.to_visit.append((normalized, 0))
            self.to_visit_set.add(normalized)

    async def load_existing_results(self) -> bool:
        """Load existing results, normalizing and deduplicating relay URLs."""
        if not os.path.exists(self.output_file):
            logger.info(
                "No existing results file found at %s, starting fresh",
                self.output_file,
            )
            self._enqueue_initial_relay()
            return False

        try:
            logger.info("Loading existing results from %s", self.output_file)
            with open(self.output_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            existing_relays = data.get("functioning_relays", [])
            logger.info(
                "Found %d existing functioning relays to verify",
                len(existing_relays),
            )

            if not existing_relays:
                logger.info("No existing relays found, starting fresh")
                self._enqueue_initial_relay()
                return False

            added = 0
            collapsed = 0
            rejected = 0
            for raw_relay in existing_relays:
                if not isinstance(raw_relay, str):
                    rejected += 1
                    continue
                normalized = normalize_strict_relay_url(
                    raw_relay, allow_private=self.allow_private_ips
                )
                if not normalized:
                    rejected += 1
                    continue
                if normalized in self.to_visit_set:
                    collapsed += 1
                    continue
                self.to_visit.append((normalized, 0))
                self.to_visit_set.add(normalized)
                self._existing_relays.add(normalized)
                added += 1

            if collapsed > 0:
                logger.info(
                    "Collapsed %d duplicate/non-canonical existing relay URLs",
                    collapsed,
                )
            if rejected > 0:
                logger.warning(
                    "Rejected %d invalid or disallowed existing relay URLs",
                    rejected,
                )

            if added == 0:
                self._enqueue_initial_relay()
                return False

            return True

        except Exception as exc:
            logger.error("Error loading existing results: %s", exc)
            logger.info("Starting fresh due to error")
            self._enqueue_initial_relay()
            return False

    async def _probe_and_fetch_relay(
        self,
        relay_url: str,
        should_fetch: bool,
        fetch_only: bool,
        fetch_sem: asyncio.Semaphore,
        kind3_sem: asyncio.Semaphore,
    ) -> Tuple[bool, Set[str], bool]:
        """Connect once to ``relay_url``, probe, optionally check BitChat, and fetch events.

        Returns ``(is_functioning, discovered_urls, is_bitchat)``.
        """
        connect_kwargs = await self._dns_resolver.prepare_connect_kwargs(
            relay_url,
            ssl_context=self._ssl_context,
            open_timeout=float(self.connection_timeout),
            close_timeout=self.close_timeout,
        )
        if connect_kwargs is None:
            return (fetch_only, set(), False)

        is_functioning = fetch_only
        is_bitchat = False
        discovered_urls: Set[str] = set()

        try:
            async with websockets.connect(relay_url, **connect_kwargs) as websocket:
                if self._graph_cache is not None and self._graph_cache.scope == "ephemeral":
                    websocket = _AuthTrackingSocket(websocket)
                socket_authed = False

                if not fetch_only:
                    is_functioning, socket_authed = await self._probe_on_socket(
                        websocket, relay_url
                    )
                    if not is_functioning:
                        return False, set(), False

                if self.check_bitchat and relay_url not in self._bitchat_checked:
                    self._bitchat_checked.add(relay_url)
                    try:
                        is_bitchat, _ = await verify_bitchat_on_websocket(
                            websocket,
                            relay_url,
                            self._signer,
                            timeout=self.bitchat_timeout,
                            authenticated=socket_authed,
                        )
                    except Exception as exc:
                        logger.debug(
                            "BitChat verification failed on %s: %s", relay_url, exc
                        )
                        is_bitchat = False

                if should_fetch:
                    async with fetch_sem:
                        try:
                            discovered_urls = await self._fetch_discovery_edges_on_socket(
                                websocket, relay_url, kind3_sem
                            )
                        except websockets.exceptions.ConnectionClosed:
                            # Some relays close after CLOSE/BitChat check; fall back once.
                            discovered_urls = self.extract_relays_from_events(await self.fetch_events(relay_url))
                            discovered_urls |= self._cached_edges_after_failure(websocket, relay_url)
                        except Exception as exc:
                            logger.debug(
                                "Error fetching events on reused socket for %s: %s",
                                relay_url,
                                exc,
                            )
                            discovered_urls = self._cached_edges_after_failure(websocket, relay_url)

            return is_functioning, discovered_urls, is_bitchat

        except Exception as exc:
            logger.debug("Failed processing relay %s: %s", relay_url, exc)
            return (fetch_only, set(), is_bitchat)

    async def discover_relays(self) -> Set[str]:
        """Main discovery method using continuous async worker-pool BFS."""
        loop = asyncio.get_running_loop()
        with dns_executor_scope(
            loop, max_workers=max(128, self.dns_concurrency * 4)
        ):
            logger.info("Checking for existing results to build upon...")
            await self.load_existing_results()

            logger.info(
                "Starting relay discovery (concurrency=%d, fetch_concurrency=%d, "
                "dns_concurrency=%d, max_depth=%d, check_bitchat=%s)",
                self.batch_size,
                self.fetch_concurrency,
                self.dns_concurrency,
                self.max_depth,
                self.check_bitchat,
            )

            # Priority queue ordered by (depth, seq) to preserve BFS depth order
            # while eliminating lockstep batch barriers.
            pending_heap: List[Tuple[int, int, str, bool]] = []
            best_depth: Dict[str, int] = {}
            queued_fetch: Set[str] = set()
            seq = 0

            while self.to_visit:
                relay_url, depth = self.to_visit.popleft()
                if depth > self.max_depth:
                    continue
                if relay_url not in best_depth or depth < best_depth[relay_url]:
                    best_depth[relay_url] = depth
                    heapq.heappush(pending_heap, (depth, seq, relay_url, False))
                    seq += 1

            self.to_visit_set = set(best_depth.keys())

            if not pending_heap:
                logger.info("Discovery completed (no relays queued)!")
                return self.functioning_relays

            fetch_sem = asyncio.Semaphore(self.fetch_concurrency)
            kind3_sem = asyncio.Semaphore(
                min(self.fetch_concurrency, DEFAULT_KIND3_FALLBACK_CONCURRENCY)
            )
            work_available = asyncio.Event()
            work_available.set()
            done_event = asyncio.Event()

            active_workers = 0
            processed_since_save = 0
            last_save_time = time.monotonic()
            last_progress_log = 0

            def _maybe_checkpoint(force: bool = False) -> None:
                nonlocal processed_since_save, last_save_time, last_progress_log
                now = time.monotonic()
                visited_count = len(self.visited_relays)
                if force or (
                    processed_since_save >= self.save_point
                    and (now - last_save_time) >= self.save_interval
                ):
                    # Reflect remaining count for progress_info
                    self._pending_count_snapshot = len(pending_heap) + active_workers
                    logger.info(
                        "Progress checkpoint: %d processed, %d functioning, ~%d queued",
                        visited_count,
                        len(self.functioning_relays),
                        len(pending_heap),
                    )
                    self.save_results()
                    processed_since_save = 0
                    last_save_time = now
                if visited_count - last_progress_log >= 250:
                    last_progress_log = visited_count
                    self.stats.print_stats()

            async def worker() -> None:
                nonlocal active_workers, seq, processed_since_save

                while True:
                    while not pending_heap:
                        if active_workers == 0:
                            done_event.set()
                            work_available.set()
                            return
                        work_available.clear()
                        await work_available.wait()
                        if done_event.is_set():
                            return

                    depth, _, relay_url, fetch_only = heapq.heappop(pending_heap)

                    if depth > self.max_depth:
                        continue

                    # Effective depth may have improved while sitting in heap
                    effective_depth = min(depth, best_depth.get(relay_url, depth))

                    if fetch_only:
                        if relay_url in self.fetched_relays:
                            continue
                        self.fetched_relays.add(relay_url)
                        should_fetch = True
                    else:
                        if relay_url in self.visited_relays:
                            continue
                        self.visited_relays.add(relay_url)
                        self.to_visit_set.discard(relay_url)
                        should_fetch = effective_depth < self.max_depth
                        if should_fetch:
                            self.fetched_relays.add(relay_url)

                    active_workers += 1
                    try:
                        is_ok, new_relays, is_bitchat = await self._probe_and_fetch_relay(
                            relay_url,
                            should_fetch=should_fetch,
                            fetch_only=fetch_only,
                            fetch_sem=fetch_sem,
                            kind3_sem=kind3_sem,
                        )

                        if not fetch_only:
                            processed_since_save += 1
                            if is_ok:
                                self.functioning_relays.add(relay_url)
                                self.stats.functioning_relays = len(
                                    self.functioning_relays
                                )
                                if relay_url in self._existing_relays:
                                    self.stats.existing_relays_verified += 1
                                if is_bitchat:
                                    self.bitchat_relays.add(relay_url)
                                    self.stats.bitchat_relays = len(self.bitchat_relays)
                            else:
                                if relay_url in self._existing_relays:
                                    self.stats.existing_relays_failed += 1

                        if new_relays:
                            child_depth = effective_depth + 1
                            if child_depth <= self.max_depth:
                                added_any = False
                                for new_url in new_relays:
                                    if not new_url:
                                        continue
                                    prev_depth = best_depth.get(new_url)
                                    if prev_depth is None:
                                        best_depth[new_url] = child_depth
                                        self.to_visit_set.add(new_url)
                                        self.stats.total_relays_found += 1
                                        heapq.heappush(
                                            pending_heap,
                                            (child_depth, seq, new_url, False),
                                        )
                                        seq += 1
                                        added_any = True
                                    elif child_depth < prev_depth:
                                        best_depth[new_url] = child_depth
                                        # If already verified at max_depth without fetching,
                                        # schedule a fetch-only pass at the shallower depth.
                                        if (
                                            new_url in self.functioning_relays
                                            and child_depth < self.max_depth
                                            and new_url not in self.fetched_relays
                                            and new_url not in queued_fetch
                                        ):
                                            queued_fetch.add(new_url)
                                            heapq.heappush(
                                                pending_heap,
                                                (child_depth, seq, new_url, True),
                                            )
                                            seq += 1
                                            added_any = True
                                if added_any:
                                    work_available.set()

                        _maybe_checkpoint()

                    except Exception as exc:
                        logger.debug("Worker error on %s: %s", relay_url, exc)
                    finally:
                        active_workers -= 1
                        if not pending_heap and active_workers == 0:
                            done_event.set()
                            work_available.set()

            workers = [asyncio.create_task(worker()) for _ in range(self.batch_size)]
            await asyncio.gather(*workers)

            self._pending_count_snapshot = 0
            self.to_visit_set.clear()
            logger.info("Discovery completed!")
            return self.functioning_relays

    def save_results(self, output_file: Optional[str] = None):
        """Save discovery results atomically to a JSON file."""
        if output_file is None:
            output_file = self.output_file

        relays_remaining = getattr(self, "_pending_count_snapshot", len(self.to_visit))

        results = {
            "discovery_settings": {
                "initial_relay": self.initial_relay,
                "max_depth": self.max_depth,
                "connection_timeout": self.connection_timeout,
                "save_point": self.save_point,
                "batch_size": self.batch_size,
            },
            "progress_info": {
                "relays_processed": len(self.visited_relays),
                "relays_remaining": relays_remaining,
                "discovery_complete": relays_remaining == 0,
                "last_saved": time.time(),
            },
            "statistics": {
                "total_relays_found": self.stats.total_relays_found,
                "functioning_relays_count": len(self.functioning_relays),
                "events_processed": self.stats.events_processed,
                "existing_relays_verified": self.stats.existing_relays_verified,
                "existing_relays_failed": self.stats.existing_relays_failed,
                "discovery_duration": time.time() - self.stats.start_time,
            },
            "functioning_relays": sorted(self.functioning_relays),
        }

        tmp_file = f"{output_file}.tmp.{os.getpid()}"
        with open(tmp_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        os.replace(tmp_file, output_file)

        logger.info("Results saved to %s", output_file)

    def save_bitchat_results(self, output_file: Optional[str] = None):
        """Save verified BitChat-compatible relay URLs (one per line)."""
        target = output_file or self.bitchat_output_file
        if not target:
            return
        tmp_file = f"{target}.tmp.{os.getpid()}"
        with open(tmp_file, "w", encoding="utf-8") as f:
            for relay in sorted(self.bitchat_relays):
                f.write(f"{relay}\n")
        os.replace(tmp_file, target)
        logger.info(
            "Saved %d BitChat-compatible relays to %s",
            len(self.bitchat_relays),
            target,
        )


async def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="Discover Nostr relays using breadth-first search"
    )
    parser.add_argument(
        "initial_relay",
        help="Initial relay URL to start discovery from (e.g., wss://relay.damus.io)",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=3,
        help="Maximum depth for breadth-first search (default: 3)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=5,
        help="Connection timeout in seconds (default: 5)",
    )
    parser.add_argument(
        "--output",
        default="relay_discovery_results.json",
        help="Output file for results (default: relay_discovery_results.json)",
    )
    parser.add_argument(
        "--save-point",
        type=int,
        default=SAVE_POINT,
        help=f"Save progress every N relays processed (default: {SAVE_POINT})",
    )
    parser.add_argument(
        "--batch-size",
        "--concurrency",
        dest="batch_size",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"Maximum concurrent relay workers (default: {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "--fetch-concurrency",
        type=int,
        default=None,
        help=(
            "Maximum concurrent event-fetching downloads "
            f"(default: min(concurrency, {DEFAULT_FETCH_CONCURRENCY}))"
        ),
    )
    parser.add_argument(
        "--dns-concurrency",
        type=int,
        default=DEFAULT_DNS_CONCURRENCY,
        help=f"Maximum concurrent DNS queries (default: {DEFAULT_DNS_CONCURRENCY})",
    )
    parser.add_argument(
        "--fetch-timeout",
        type=float,
        default=DEFAULT_FETCH_TIMEOUT,
        help=f"Maximum seconds per relay event fetch (default: {DEFAULT_FETCH_TIMEOUT})",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help=f"Idle seconds before ending event fetch (default: {DEFAULT_IDLE_TIMEOUT})",
    )
    parser.add_argument(
        "--bitchat-output",
        default=None,
        help=(
            "Optional output path for BitChat-compatible (kind 20000 read+write) "
            "relays verified on the same WebSocket connection during discovery"
        ),
    )
    parser.add_argument(
        "--bitchat-timeout",
        type=float,
        default=DEFAULT_BITCHAT_TIMEOUT,
        help=(
            "Timeout in seconds for inline BitChat kind 20000 verification "
            f"(default: {DEFAULT_BITCHAT_TIMEOUT})"
        ),
    )
    parser.add_argument(
        "--legacy-fetch",
        action="store_true",
        help="Query kinds [3, 10002] together instead of NIP-65 (kind 10002) first",
    )
    parser.add_argument(
        "--graph-cache",
        metavar="PATH",
        help="Experimental gzip cache of public discovery edges; omitted by default",
    )
    parser.add_argument(
        "--private-key",
        default=os.environ.get("NOSTR_PRIVATE_KEY")
        or os.environ.get("NOSTR_SECRET_KEY"),
        help=(
            "64-character hex or nsec Nostr private key for NIP-42 authentication "
            "(default: NOSTR_PRIVATE_KEY / NOSTR_SECRET_KEY or an ephemeral key)"
        ),
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow ws:// and private/loopback relay hosts (for local testing only)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )

    args = parser.parse_args()

    if args.graph_cache and (args.allow_private or args.legacy_fetch):
        parser.error("--graph-cache cannot be combined with --allow-private or --legacy-fetch")

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    discovery = NostrRelayDiscovery(
        args.initial_relay,
        args.max_depth,
        args.timeout,
        args.output,
        args.save_point,
        args.batch_size,
        args.private_key,
        fetch_concurrency=args.fetch_concurrency,
        dns_concurrency=args.dns_concurrency,
        fetch_timeout=args.fetch_timeout,
        idle_timeout=args.idle_timeout,
        bitchat_output_file=args.bitchat_output,
        bitchat_timeout=args.bitchat_timeout,
        prefer_nip65=not args.legacy_fetch,
        allow_private_ips=args.allow_private,
        graph_cache_file=args.graph_cache,
    )
    if not discovery.is_valid_relay_url(args.initial_relay):
        print(f"Error: Invalid relay URL: {args.initial_relay}")
        print("Relay URL should start with ws:// or wss://")
        return 1

    try:
        functioning_relays = await discovery.discover_relays()

        print("\n=== DISCOVERY COMPLETED ===")
        discovery.stats.print_stats()

        print(f"\n=== FUNCTIONING RELAYS ({len(functioning_relays)}) ===")
        for relay in sorted(functioning_relays):
            print(f"  {relay}")

        discovery.save_results()
        if discovery.bitchat_output_file:
            discovery.save_bitchat_results()

        discovery.save_graph_cache()

        return 0

    except KeyboardInterrupt:
        print("\nDiscovery interrupted by user")
        discovery.save_results()
        if discovery.bitchat_output_file:
            discovery.save_bitchat_results()
        return 1
    except Exception as exc:
        logger.error("Discovery failed: %s", exc)
        return 1


if __name__ == "__main__":
    import sys

    sys.exit(asyncio.run(main()))
