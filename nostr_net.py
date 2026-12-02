#!/usr/bin/env python3
"""
Shared high-performance async Nostr networking, DNS, and NIP-01/NIP-42 utilities.

Used by both ``nostr_relay_discovery.py`` and ``filter_bitchat_relays.py`` to
eliminate redundant handshakes, avoid IPv6/stub-resolver DNS stalls, reuse TLS
contexts, and speak canonical compact NIP-01 JSON.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import logging
import queue
import secrets
import socket
import ssl
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from embit import bech32, ec

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    resource = None  # type: ignore[assignment]

try:
    from websockets.asyncio.client import get_proxy as _ws_get_proxy
    from websockets.uri import parse_uri as _ws_parse_uri
except Exception:  # pragma: no cover - older websockets fallback
    _ws_get_proxy = None  # type: ignore[assignment]
    _ws_parse_uri = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)


def compact_json(payload: Any) -> str:
    """Serialize a Nostr protocol message as canonical compact JSON.

    Some relays validate event IDs directly against raw JSON slices and reject
    events serialized with extra whitespace after commas or colons.
    """
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def clean_relay_input_line(line: str) -> str:
    """Clean one input line from stdin/file, stripping whitespace and JSON quotes."""
    cleaned = line.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ('"', "'"):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def canonical_relay_key(url: str) -> Tuple[str, str, int, str]:
    """Return a canonical (scheme, host, port, path) tuple for deduplicating probes."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    default_port = 443 if scheme == "wss" else 80
    port = parsed.port or default_port
    path = parsed.path.rstrip("/")
    return (scheme, host, port, path)


def safe_concurrency(
    requested: int,
    *,
    min_value: int = 1,
    max_cap: int = 512,
) -> int:
    """Clamp requested socket concurrency safely below the OS open-file limit."""
    requested = max(min_value, int(requested))
    limit = max_cap
    if resource is not None:
        try:
            soft_limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
            if soft_limit and soft_limit > 0:
                # Reserve headroom for stdio, DNS sockets, and local files.
                fd_budget = max(16, min(soft_limit - 128, soft_limit // 3))
                limit = min(limit, fd_budget)
        except (OSError, ValueError):
            pass
    return max(min_value, min(requested, limit))


def create_shared_ssl_context() -> ssl.SSLContext:
    """Create one reusable SSLContext to avoid reloading system CA certs per socket."""
    return ssl.create_default_context()


class _DaemonThreadPoolExecutor(ThreadPoolExecutor):
    """Lightweight daemon thread pool for blocking getaddrinfo() calls.

    Subclasses ``ThreadPoolExecutor`` so ``loop.set_default_executor`` accepts
    it, while spawning daemon threads outside stdlib's atexit join registry so
    stuck OS ``getaddrinfo()`` calls on lame DNS delegations do not stall
    process exit after all results have been saved.
    """

    def __init__(self, max_workers: int = 64, thread_name_prefix: str = "nostr-dns"):
        self._max_workers = max(16, int(max_workers))
        self._prefix = thread_name_prefix
        self._queue: queue.SimpleQueue = queue.SimpleQueue()
        self._lock = threading.Lock()
        self._threads: List[threading.Thread] = []
        self._shutdown = False

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            fut, fn, args, kwargs = item
            if not fut.set_running_or_notify_cancel():
                continue
            try:
                result = fn(*args, **kwargs)
            except BaseException as exc:
                fut.set_exception(exc)
            else:
                fut.set_result(result)

    def _maybe_spawn_worker(self) -> None:
        with self._lock:
            if len(self._threads) >= self._max_workers:
                return
            idx = len(self._threads)
            t = threading.Thread(
                target=self._worker,
                name=f"{self._prefix}-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def submit(self, fn: Callable, /, *args: Any, **kwargs: Any) -> Future:
        if self._shutdown:
            raise RuntimeError("cannot schedule new futures after shutdown")
        fut: Future = Future()
        self._queue.put((fut, fn, args, kwargs))
        self._maybe_spawn_worker()
        return fut

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self._shutdown = True
        with self._lock:
            n = len(self._threads)
        for _ in range(n):
            self._queue.put(None)
        if wait:
            for t in list(self._threads):
                t.join(timeout=1.0)


@contextmanager
def dns_executor_scope(
    loop: asyncio.AbstractEventLoop,
    max_workers: int = 64,
):
    """Temporarily attach a daemon thread pool for getaddrinfo and restore on exit."""
    prev_executor = getattr(loop, "_default_executor", None)
    executor = _DaemonThreadPoolExecutor(
        max_workers=max(16, int(max_workers)),
        thread_name_prefix="nostr-dns",
    )
    loop.set_default_executor(executor)
    try:
        yield executor
    finally:
        # Restore the caller's previous executor before shutting down ours
        # so subsequent work on the same event loop never sees a dead executor.
        loop._default_executor = prev_executor  # type: ignore[attr-defined]
        executor.shutdown(wait=False)


def ensure_dns_executor(
    loop: asyncio.AbstractEventLoop,
    max_workers: int = 64,
) -> _DaemonThreadPoolExecutor:
    """Attach an adequately sized daemon thread pool for getaddrinfo calls."""
    executor = _DaemonThreadPoolExecutor(
        max_workers=max(16, int(max_workers)),
        thread_name_prefix="nostr-dns",
    )
    loop.set_default_executor(executor)
    return executor


def load_nostr_private_key(
    secret_str: Optional[str],
    *,
    arg_name: str = "--private-key",
) -> ec.PrivateKey:
    """Load a Nostr secp256k1 private key (64-char hex or NIP-19 nsec) or generate one."""
    if secret_str is None or not str(secret_str).strip():
        while True:
            try:
                return ec.PrivateKey(secrets.token_bytes(32))
            except ValueError:
                continue

    cleaned = str(secret_str).strip()

    if cleaned.lower().startswith("nsec1"):
        encoding, hrp, data = bech32.bech32_decode(cleaned)
        if encoding != bech32.Encoding.BECH32 or hrp != "nsec" or not data:
            raise ValueError(f"{arg_name} is not a valid nsec bech32 secret")
        converted = bech32.convertbits(data, 5, 8, False)
        if not converted or len(converted) != 32:
            raise ValueError(f"{arg_name} is not a valid nsec bech32 secret")
        secret = bytes(converted)
    else:
        try:
            secret = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(
                f"{arg_name} must be 64 hexadecimal characters"
            ) from exc

        if len(secret) != 32:
            raise ValueError(f"{arg_name} must be 64 hexadecimal characters")

    try:
        return ec.PrivateKey(secret)
    except ValueError as exc:
        raise ValueError(
            f"{arg_name} is not a valid secp256k1 secret"
        ) from exc


class NostrSigner:
    """Fast BIP-340 Nostr event signer with precomputed public key."""

    def __init__(self, private_key: ec.PrivateKey):
        self.private_key = private_key
        self.pubkey_bytes = private_key.xonly()
        self.pubkey_hex = self.pubkey_bytes.hex()
        self.public_key = ec.PublicKey.from_xonly(self.pubkey_bytes)

    def sign_event(
        self,
        kind: int,
        tags: List[List[str]],
        content: str,
        *,
        created_at: Optional[int] = None,
        verify: bool = True,
    ) -> Dict[str, Any]:
        """Build and BIP-340 sign a Nostr event."""
        timestamp = int(time.time()) if created_at is None else int(created_at)
        event: Dict[str, Any] = {
            "pubkey": self.pubkey_hex,
            "created_at": timestamp,
            "kind": kind,
            "tags": tags,
            "content": content,
        }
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
        event["id"] = event_id.hex()
        signature = self.private_key.schnorr_sign(event_id)
        if verify and not self.public_key.schnorr_verify(signature, event_id):
            raise RuntimeError("generated an invalid BIP-340 signature")
        event["sig"] = signature.serialize().hex()
        return event

    def build_auth_event(
        self,
        relay_url: str,
        challenge: str,
        *,
        created_at: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Build and sign a NIP-42 kind 22242 authentication event."""
        return self.sign_event(
            22242,
            [["relay", relay_url], ["challenge", challenge]],
            "",
            created_at=created_at,
            verify=True,
        )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _has_proxy_for_url(url: str) -> bool:
    if _ws_get_proxy is None or _ws_parse_uri is None:
        return False
    try:
        return _ws_get_proxy(_ws_parse_uri(url)) is not None
    except Exception:
        return False


class AsyncDNSResolver:
    """Bounded, IPv4-first async DNS resolver with IPv6 fallback and caching.

    Avoids flooding stub resolvers (e.g. systemd-resolved / VPN DNS) and avoids
    5-second AAAA stalls on IPv4-only links or broken authoritative DNS zones,
    while preserving IPv6-only relay support via fallback.
    """

    def __init__(
        self,
        dns_concurrency: int = 24,
        ipv4_timeout: float = 2.0,
        ipv6_timeout: float = 1.2,
        retries: int = 1,
    ):
        self.dns_concurrency = max(1, int(dns_concurrency))
        self.ipv4_timeout = float(ipv4_timeout)
        self.ipv6_timeout = float(ipv6_timeout)
        self.retries = max(0, int(retries))
        self._sem: Optional[asyncio.Semaphore] = None
        self._sem_loop: Optional[asyncio.AbstractEventLoop] = None
        self._cache: Dict[Tuple[str, int], List[str]] = {}
        self._inflight: Dict[Tuple[str, int], asyncio.Future] = {}

    def _get_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._sem is None or self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(self.dns_concurrency)
            self._sem_loop = loop
        return self._sem

    async def resolve(self, host: str, port: int) -> List[str]:
        """Resolve ``(host, port)`` to a deduplicated list of IP strings."""
        host = host.strip().lower()
        if not host:
            return []
        if _is_ip_literal(host):
            return [host]

        key = (host, int(port))
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        inflight = self._inflight.get(key)
        if inflight is not None:
            return await inflight

        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._inflight[key] = fut
        sem = self._get_semaphore()
        eai_nodata = getattr(socket, "EAI_NODATA", None)

        ips: List[str] = []
        permanent_fail = False
        try:
            for attempt in range(self.retries + 1):
                step_timeout = (
                    self.ipv4_timeout if attempt == 0 else min(1.0, self.ipv4_timeout)
                )
                async with sem:
                    try:
                        infos = await asyncio.wait_for(
                            loop.getaddrinfo(
                                host,
                                port,
                                family=socket.AF_INET,
                                type=socket.SOCK_STREAM,
                            ),
                            timeout=step_timeout,
                        )
                        ips = list(dict.fromkeys(info[4][0] for info in infos))
                        break
                    except socket.gaierror as exc:
                        if exc.errno == socket.EAI_AGAIN and attempt < self.retries:
                            await asyncio.sleep(0.08)
                            continue
                        if exc.errno == socket.EAI_NONAME:
                            # NXDOMAIN: domain does not exist at all; skip AAAA wait.
                            permanent_fail = True
                            break
                        # Fall back to IPv6 for IPv6-only hosts (e.g. EAI_NODATA)
                        if eai_nodata is None or exc.errno == eai_nodata:
                            try:
                                infos = await asyncio.wait_for(
                                    loop.getaddrinfo(
                                        host,
                                        port,
                                        family=socket.AF_INET6,
                                        type=socket.SOCK_STREAM,
                                    ),
                                    timeout=self.ipv6_timeout,
                                )
                                ips = list(
                                    dict.fromkeys(info[4][0] for info in infos)
                                )
                            except Exception:
                                permanent_fail = True
                        else:
                            permanent_fail = True
                        break
                    except asyncio.TimeoutError:
                        if attempt < self.retries:
                            await asyncio.sleep(0.08)
                            continue
                        break
        finally:
            if ips or permanent_fail:
                self._cache[key] = ips
            if not fut.done():
                fut.set_result(ips)
            self._inflight.pop(key, None)

        return ips

    async def prepare_connect_kwargs(
        self,
        url: str,
        *,
        ssl_context: ssl.SSLContext,
        open_timeout: float,
        close_timeout: float = 0.5,
        max_size: int = 2**20,
        max_queue: int = 64,
        compression: Optional[str] = "deflate",
    ) -> Optional[Dict[str, Any]]:
        """Resolve DNS and return kwargs for ``websockets.connect`` (or None on DNS fail)."""
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return None

        kwargs: Dict[str, Any] = {
            "open_timeout": open_timeout,
            "close_timeout": close_timeout,
            "max_size": max_size,
            "max_queue": max_queue,
            "ping_interval": None,
            "compression": compression,
        }
        if parsed.scheme == "wss":
            kwargs["ssl"] = ssl_context

        if _has_proxy_for_url(url):
            kwargs["happy_eyeballs_delay"] = 0.25
            return kwargs

        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        ips = await self.resolve(host, port)
        if not ips:
            return None

        kwargs["host"] = ips[0]
        return kwargs


async def verify_bitchat_on_websocket(
    websocket: Any,
    relay_url: str,
    signer: NostrSigner,
    *,
    timeout: float = 6.0,
    authenticated: bool = False,
    pending_challenge: Optional[str] = None,
    created_at: Optional[int] = None,
) -> Tuple[bool, str]:
    """Verify BitChat kind 20000 read and write support on an open WebSocket.

    Pipelines ``REQ`` (kind 20000, limit 1) and ``EVENT`` (kind 20000) in a
    single round-trip over the existing socket, completing NIP-42 ``AUTH`` if
    challenged on connect, read, or write.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.5, float(timeout))
    auth_attempted = authenticated

    read_ok: Optional[bool] = None
    write_ok: Optional[bool] = None
    read_needs_auth = False
    write_needs_auth = False
    retried_read = False
    retried_write = False
    reason_out = "timeout"

    sub_id = secrets.token_hex(8)
    req_payload = compact_json(["REQ", sub_id, {"kinds": [20000], "limit": 1}])
    test_ts = int(time.time()) if created_at is None else int(created_at)
    test_content = f"test_{test_ts}_{secrets.token_hex(4)}"
    test_event = signer.sign_event(
        20000,
        [["n", "test"], ["g", "test"]],
        test_content,
        created_at=created_at,
        verify=True,
    )
    evt_payload = compact_json(["EVENT", test_event])

    async def do_auth(challenge: str) -> bool:
        nonlocal authenticated, auth_attempted, read_ok, write_ok
        auth_attempted = True
        auth_ev = signer.build_auth_event(
            relay_url, challenge, created_at=created_at
        )
        await websocket.send(compact_json(["AUTH", auth_ev]))
        while True:
            rem = deadline - loop.time()
            if rem <= 0:
                return False
            raw_msg = await asyncio.wait_for(websocket.recv(), timeout=rem)
            try:
                msg = json.loads(raw_msg)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(msg, list) or not msg:
                continue
            if (
                msg[0] == "OK"
                and len(msg) >= 3
                and msg[1] == auth_ev["id"]
            ):
                authenticated = msg[2] is True
                return authenticated
            if (
                msg[0] in ("EOSE", "EVENT")
                and len(msg) >= 2
                and msg[1] == sub_id
                and read_ok is not True
            ):
                read_ok = True
                await websocket.send(compact_json(["CLOSE", sub_id]))
            elif (
                msg[0] == "OK"
                and len(msg) >= 3
                and msg[1] == test_event["id"]
                and msg[2] is True
            ):
                write_ok = True

    await websocket.send(req_payload)
    await websocket.send(evt_payload)

    async def authenticate_and_retry(challenge: str) -> bool:
        nonlocal read_ok, write_ok, read_needs_auth, write_needs_auth
        nonlocal retried_read, retried_write
        if not await do_auth(challenge):
            return False
        if read_ok is not True and not retried_read:
            retried_read = True
            read_ok = None
            read_needs_auth = False
            await websocket.send(req_payload)
        if write_ok is not True and not retried_write:
            retried_write = True
            write_ok = None
            write_needs_auth = False
            await websocket.send(evt_payload)
        return True

    while read_ok is not True or write_ok is not True:
        if (read_ok is False and not read_needs_auth) or (
            write_ok is False and not write_needs_auth
        ):
            break
        rem = deadline - loop.time()
        if rem <= 0:
            break
        try:
            raw = await asyncio.wait_for(websocket.recv(), timeout=rem)
        except asyncio.TimeoutError:
            break

        try:
            msg = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            continue

        if not isinstance(msg, list) or not msg:
            continue

        msg_type = msg[0]

        if msg_type == "AUTH" and len(msg) >= 2 and isinstance(msg[1], str):
            pending_challenge = msg[1]
            if not auth_attempted:
                if not await authenticate_and_retry(pending_challenge):
                    if read_needs_auth or write_needs_auth:
                        reason_out = "auth_rejected"
                        break
                    # Proactive AUTH was rejected, but the relay may still
                    # allow unauthenticated kind 20000 read/write; continue
                    # reading responses for our already-sent REQ/EVENT.

        elif msg_type in ("EOSE", "EVENT") and len(msg) >= 2 and msg[1] == sub_id:
            if read_ok is not True:
                read_ok = True
                read_needs_auth = False
                await websocket.send(compact_json(["CLOSE", sub_id]))

        elif msg_type == "CLOSED" and len(msg) >= 2 and msg[1] == sub_id:
            reason = str(msg[2]) if len(msg) > 2 else ""
            if "auth-required" in reason.lower() and not auth_attempted:
                if pending_challenge is not None:
                    if await authenticate_and_retry(pending_challenge):
                        continue
                    reason_out = "auth_rejected"
                    break
                # Wait briefly in case AUTH challenge arrives on the next frame
                read_ok = False
                read_needs_auth = True
                reason_out = f"read_closed:{reason[:60]}"
                continue
            read_ok = False
            read_needs_auth = False
            reason_out = f"read_closed:{reason[:60]}"

        elif msg_type == "OK" and len(msg) >= 3 and msg[1] == test_event["id"]:
            if msg[2] is True:
                write_ok = True
                write_needs_auth = False
            else:
                reason = str(msg[3]) if len(msg) > 3 else ""
                if "auth-required" in reason.lower() and not auth_attempted:
                    if pending_challenge is not None:
                        if await authenticate_and_retry(pending_challenge):
                            continue
                        reason_out = "auth_rejected"
                        break
                    # Wait briefly in case AUTH challenge arrives on the next frame
                    write_ok = False
                    write_needs_auth = True
                    reason_out = f"write_rejected:{reason[:60]}"
                    continue
                write_ok = False
                write_needs_auth = False
                reason_out = f"write_rejected:{reason[:60]}"

    passed = read_ok is True and write_ok is True
    return passed, ("ok" if passed else reason_out)
