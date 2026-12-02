#!/usr/bin/env python3
"""
BitChat Relay Verification & Filtration Tool

Filters candidate Nostr relay URLs for BitChat compatibility (kind 20000
ephemeral event read AND write support), responding to NIP-42 authentication
challenges when required.

Reads relay URLs from stdin (or --input), tests each unique canonical relay
concurrently over a single pipelined WebSocket connection, and writes passing
relay URLs to stdout.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from typing import Dict, Iterable, List, Optional, Tuple

import websockets

from nostr_net import (
    AsyncDNSResolver,
    NostrSigner,
    canonical_relay_key,
    clean_relay_input_line,
    create_shared_ssl_context,
    dns_executor_scope,
    load_nostr_private_key,
    normalize_strict_relay_url,
    safe_concurrency,
    verify_bitchat_on_websocket,
)

logger = logging.getLogger(__name__)

DEFAULT_CONCURRENCY = 250
DEFAULT_DNS_CONCURRENCY = 24
DEFAULT_TOTAL_TIMEOUT = 8.0
DEFAULT_OPEN_TIMEOUT = 5.0
DEFAULT_OP_TIMEOUT = 4.5
DEFAULT_CLOSE_TIMEOUT = 0.5


class BitChatRelayFilter:
    """Async BitChat (kind 20000 read + write) relay verifier."""

    def __init__(
        self,
        *,
        concurrency: int = DEFAULT_CONCURRENCY,
        dns_concurrency: int = DEFAULT_DNS_CONCURRENCY,
        timeout: float = DEFAULT_TOTAL_TIMEOUT,
        open_timeout: float = DEFAULT_OPEN_TIMEOUT,
        op_timeout: float = DEFAULT_OP_TIMEOUT,
        close_timeout: float = DEFAULT_CLOSE_TIMEOUT,
        private_key: Optional[str] = None,
        allow_private_ips: bool = False,
    ):
        self.concurrency = safe_concurrency(concurrency)
        self.dns_concurrency = max(1, int(dns_concurrency))
        self.timeout = max(1.0, float(timeout))
        self.open_timeout = min(self.timeout, max(0.5, float(open_timeout)))
        self.op_timeout = min(self.timeout, max(0.5, float(op_timeout)))
        self.close_timeout = float(close_timeout)
        self.allow_private_ips = bool(allow_private_ips)
        self.private_key = load_nostr_private_key(
            private_key, arg_name="NOSTR_SECRET_KEY"
        )
        self._signer = NostrSigner(self.private_key)
        self._ssl_context = create_shared_ssl_context()
        self._dns_resolver = AsyncDNSResolver(
            dns_concurrency=self.dns_concurrency,
            ipv4_timeout=min(2.0, self.open_timeout),
            allow_private_ips=self.allow_private_ips,
        )

    async def check_relay(self, relay_url: str) -> Tuple[bool, str]:
        """Verify kind 20000 read and write support on one relay over a single socket."""
        normalized = normalize_strict_relay_url(
            relay_url, allow_private=self.allow_private_ips
        )
        if not normalized:
            return False, "invalid_url"

        loop = asyncio.get_running_loop()
        connect_kwargs = await self._dns_resolver.prepare_connect_kwargs(
            normalized,
            ssl_context=self._ssl_context,
            open_timeout=self.open_timeout,
            close_timeout=self.close_timeout,
            max_queue=32,
        )
        if connect_kwargs is None:
            return False, "dns_fail"

        deadline = loop.time() + self.timeout
        try:
            rem_open = min(self.open_timeout, max(0.5, deadline - loop.time()))
            connect_kwargs["open_timeout"] = rem_open
            async with websockets.connect(normalized, **connect_kwargs) as websocket:
                remaining = min(self.op_timeout, deadline - loop.time())
                if remaining <= 0:
                    return False, "timeout"
                return await verify_bitchat_on_websocket(
                    websocket,
                    normalized,
                    self._signer,
                    timeout=remaining,
                )
        except Exception as exc:
            logger.debug("BitChat check failed for %s: %s", normalized, exc)
            return False, f"err:{type(exc).__name__}"

    async def filter_relays(
        self,
        relay_urls: Iterable[str],
        *,
        deduplicate_output: bool = False,
        on_pass=None,
    ) -> List[str]:
        """Filter candidate relay URLs concurrently and return passing URLs.

        Canonical duplicates (e.g. ``wss://host`` and ``wss://host:443``) are
        probed only once; all matching input URLs are emitted unless
        ``deduplicate_output=True``.
        """
        loop = asyncio.get_running_loop()
        with dns_executor_scope(
            loop, max_workers=max(128, self.dns_concurrency * 4)
        ):
            groups: Dict[Tuple[str, str, int, str], List[str]] = {}
            for raw in relay_urls:
                cleaned = clean_relay_input_line(raw)
                if not cleaned:
                    continue
                normalized = normalize_strict_relay_url(
                    cleaned, allow_private=self.allow_private_ips
                )
                if not normalized:
                    continue
                key = canonical_relay_key(normalized)
                if not key[1]:
                    continue
                bucket = groups.setdefault(key, [])
                if cleaned not in bucket:
                    bucket.append(cleaned)

            if not groups:
                return []

            sem = asyncio.Semaphore(self.concurrency)
            passing: List[str] = []

            async def _worker(
                key: Tuple[str, str, int, str], urls: List[str]
            ) -> None:
                # Prefer bare host form (without explicit default port) as probe URL
                probe_url = min(urls, key=len)
                async with sem:
                    ok, _ = await self.check_relay(probe_url)
                if ok:
                    emitted = [probe_url] if deduplicate_output else urls
                    for u in emitted:
                        passing.append(u)
                        if on_pass is not None:
                            on_pass(u)

            await asyncio.gather(
                *(_worker(key, urls) for key, urls in groups.items())
            )
            return passing


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


async def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Filter Nostr relays for BitChat (kind 20000 read+write) compatibility."
    )
    parser.add_argument(
        "--input",
        help="Input file containing relay URLs (one per line). Defaults to stdin.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=_env_int("CONCURRENCY", DEFAULT_CONCURRENCY),
        help=(
            "Maximum relays to verify concurrently "
            f"(default: CONCURRENCY env or {DEFAULT_CONCURRENCY})"
        ),
    )
    parser.add_argument(
        "--dns-concurrency",
        type=int,
        default=DEFAULT_DNS_CONCURRENCY,
        help=f"Maximum concurrent DNS lookups (default: {DEFAULT_DNS_CONCURRENCY})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TOTAL_TIMEOUT,
        help=f"Total timeout in seconds per relay (default: {DEFAULT_TOTAL_TIMEOUT})",
    )
    parser.add_argument(
        "--open-timeout",
        type=float,
        default=DEFAULT_OPEN_TIMEOUT,
        help=f"WebSocket handshake timeout in seconds (default: {DEFAULT_OPEN_TIMEOUT})",
    )
    parser.add_argument(
        "--op-timeout",
        type=float,
        default=DEFAULT_OP_TIMEOUT,
        help=(
            "Post-connect kind 20000 read+write timeout in seconds "
            f"(default: {DEFAULT_OP_TIMEOUT})"
        ),
    )
    parser.add_argument(
        "--private-key",
        default=os.environ.get("NOSTR_SECRET_KEY")
        or os.environ.get("NOSTR_PRIVATE_KEY"),
        help=(
            "Nostr private key (64-char hex or nsec) for NIP-42 authentication "
            "(default: NOSTR_SECRET_KEY / NOSTR_PRIVATE_KEY or an ephemeral key)"
        ),
    )
    parser.add_argument(
        "--dedupe",
        action="store_true",
        help="Emit each canonical relay only once (collapsing :443 duplicates)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow ws:// and private/loopback relay hosts (for local testing only)",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Print timing and count summary to stderr",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging to stderr",
    )

    args = parser.parse_args(argv)

    if args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s - %(levelname)s - %(message)s",
            stream=sys.stderr,
        )

    relays: List[str] = []
    if args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            relays = [line for line in f if line.strip()]
    elif not sys.stdin.isatty():
        relays = [line for line in sys.stdin if line.strip()]

    if not relays:
        return 0

    try:
        relay_filter = BitChatRelayFilter(
            concurrency=args.concurrency,
            dns_concurrency=args.dns_concurrency,
            timeout=args.timeout,
            open_timeout=args.open_timeout,
            op_timeout=args.op_timeout,
            private_key=args.private_key,
            allow_private_ips=args.allow_private,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    def _emit(url: str) -> None:
        sys.stdout.write(f"{url}\n")
        sys.stdout.flush()

    t0 = time.perf_counter()
    passing = await relay_filter.filter_relays(
        relays,
        deduplicate_output=args.dedupe,
        on_pass=_emit,
    )
    elapsed = time.perf_counter() - t0

    if args.stats:
        print(
            f"Filtered {len(relays)} relays in {elapsed:.2f}s "
            f"({len(passing)} BitChat-compatible, concurrency={relay_filter.concurrency})",
            file=sys.stderr,
        )

    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        sys.exit(130)
