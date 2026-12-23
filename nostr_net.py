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
import unicodedata
from urllib.parse import urlparse, urlsplit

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

UNROUTABLE_HOSTNAME_SUFFIXES = (
    ".onion",
    ".i2p",
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".arpa",
    ".example",
    ".invalid",
    ".test",
)
_DNS_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def has_disallowed_control_chars(value: str) -> bool:
    """Return True if ``value`` contains any Unicode Cc/Cf control characters."""
    return any(unicodedata.category(ch) in {"Cc", "Cf"} for ch in value)


_CONTROL_CATEGORIES = frozenset(("Cc", "Cf"))


def sanitize_log_text(value: Any, max_len: int = 200) -> str:
    """Strip control/ANSI characters from untrusted relay strings before logging."""
    text = str(value)
    if text.isascii() and text.isprintable():
        if len(text) > max_len:
            return text[:max_len] + "..."
        return text
    cleaned = "".join(
        " " if unicodedata.category(ch) in _CONTROL_CATEGORIES else ch for ch in text
    )
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def is_valid_public_dns_hostname(host: str) -> bool:
    """Validate a public RFC 1123 DNS hostname (matching BitChat iOS rules).

    Rejects raw IPv4/IPv6 literals, single-label hosts, local/Tor/reserved
    TLDs, leading/trailing hyphens, labels >63 chars, hostnames >253 chars,
    and any non-ASCII or control characters.
    """
    if not host or not isinstance(host, str):
        return False
    host = host.lower()
    if len(host) > 253 or not host.isascii() or host.endswith("."):
        return False
    if has_disallowed_control_chars(host):
        return False
    if host == "localhost" or host.endswith(UNROUTABLE_HOSTNAME_SUFFIXES):
        return False
    if _is_ip_literal(host):
        return False

    labels = host.split(".")
    if len(labels) < 2:
        return False
    if all(label.isdigit() for label in labels):
        return False

    for label in labels:
        if not (1 <= len(label) <= 63):
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if any(ch not in _DNS_LABEL_CHARS for ch in label):
            return False
    return True


def normalize_strict_relay_url(
    raw_url: str,
    *,
    allow_private: bool = False,
    allow_schemeless: bool = False,
) -> str:
    """Validate and canonicalize a relay URL against the strict GeoRelays/BitChat contract.

    By default (``allow_private=False``):
    - Requires ``wss://`` scheme (or bare hostname when ``allow_schemeless=True``)
    - Rejects control chars, whitespace, quotes, userinfo (``@``), non-root
      paths, queries (``?``), and fragments (``#``)
    - Requires a public RFC 1123 DNS hostname (rejects raw IP literals and
      unroutable suffixes)
    - Validates port bounds ``1..65535`` and strips the default port (``:443``)

    Returns the canonical ``wss://host[:port]`` URL (or ``ws://...`` when
    ``allow_private=True``), or ``""`` if invalid.
    """
    if not raw_url or not isinstance(raw_url, str):
        return ""

    cleaned = raw_url.strip(" \t\r\n")
    if not cleaned or not cleaned.isascii() or has_disallowed_control_chars(cleaned):
        return ""
    if any(ch in cleaned for ch in (" ", "\t", "\r", "\n", '"', "'", "?", "#", "@", "\\", "`", "<", ">")):
        return ""

    if "://" in cleaned:
        candidate = cleaned
    elif allow_schemeless:
        candidate = f"wss://{cleaned}"
    else:
        return ""

    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return ""

    scheme = parsed.scheme.lower()
    allowed_schemes = ("wss", "ws") if allow_private else ("wss",)
    if scheme not in allowed_schemes:
        return ""

    if parsed.username is not None or parsed.password is not None:
        return ""
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return ""

    host = (parsed.hostname or "").lower()
    if not host:
        return ""

    if allow_private:
        if not (
            is_valid_public_dns_hostname(host)
            or _is_ip_literal(host)
            or host == "localhost"
        ):
            return ""
    else:
        if not is_valid_public_dns_hostname(host):
            return ""

    if port is not None and not (1 <= port <= 65535):
        return ""

    default_port = 443 if scheme == "wss" else 80
    host_fmt = f"[{host}]" if ":" in host else host
    if port is None or port == default_port:
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


def is_global_ip(ip_str: str) -> bool:
    """Return True if ``ip_str`` is a globally routable public IP address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Explicitly reject IPv4-mapped IPv6 addresses pointing to non-global IPv4
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_global
    return ip.is_global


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
    try:
        parsed = urlparse(url.strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        default_port = 443 if scheme == "wss" else 80
        port = parsed.port or default_port
    except ValueError:
        return ("", "", 0, "")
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
        allow_private_ips: bool = False,
    ):
        self.dns_concurrency = max(1, int(dns_concurrency))
        self.ipv4_timeout = float(ipv4_timeout)
        self.ipv6_timeout = float(ipv6_timeout)
        self.retries = max(0, int(retries))
        self.allow_private_ips = bool(allow_private_ips)
        self._sem: Optional[asyncio.Semaphore] = None
        self._sem_loop: Optional[asyncio.AbstractEventLoop] = None
        self._cache: Dict[Tuple[str, int], List[str]] = {}
        self._inflight: Dict[Tuple[str, int], asyncio.Future] = {}

    def _is_allowed_ip(self, ip_str: str) -> bool:
        if self.allow_private_ips:
            return True
        return is_global_ip(ip_str)

    def _get_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._sem is None or self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(self.dns_concurrency)
            self._sem_loop = loop
        return self._sem

    async def resolve(self, host: str, port: int) -> List[str]:
        """Resolve ``(host, port)`` to a deduplicated list of allowed IP strings."""
        host = host.strip().lower()
        if not host:
            return []
        if _is_ip_literal(host):
            return [host] if self._is_allowed_ip(host) else []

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
                        raw_ips = list(dict.fromkeys(info[4][0] for info in infos))
                        if raw_ips and any(
                            not self._is_allowed_ip(ip) for ip in raw_ips
                        ):
                            logger.debug(
                                "Blocked host %s due to non-global resolved IP(s)",
                                sanitize_log_text(host),
                            )
                            ips = []
                            permanent_fail = True
                        else:
                            ips = raw_ips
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
                                raw_ips = list(
                                    dict.fromkeys(info[4][0] for info in infos)
                                )
                                if raw_ips and any(
                                    not self._is_allowed_ip(ip) for ip in raw_ips
                                ):
                                    logger.debug(
                                        "Blocked host %s due to non-global resolved IPv6",
                                        sanitize_log_text(host),
                                    )
                                    ips = []
                                    permanent_fail = True
                                else:
                                    ips = raw_ips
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
        try:
            parsed = urlparse(url)
            port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        except ValueError:
            return None
        host = parsed.hostname
        if not host or not (1 <= port <= 65535):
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
            if not self.allow_private_ips and not is_valid_public_dns_hostname(host):
                return None
            kwargs["happy_eyeballs_delay"] = 0.25
            return kwargs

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
