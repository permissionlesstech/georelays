#!/usr/bin/env python3
"""Print the relays that accept both a BitChat subscription and a test event."""
import asyncio
import json
import os
import secrets
import subprocess
import sys

import websockets

from nostr_relay_discovery import NostrRelayDiscovery


KIND = 20000
TIMEOUT = 10


def sign_event(kind, tags, content):
    """Delegate signing to nak to keep its supported NOSTR_SECRET_KEY formats."""
    try:
        result = subprocess.run(
            ["nak", "event"],
            input=json.dumps({"kind": kind, "tags": tags, "content": content}) + "\n",
            text=True,
            capture_output=True,
            check=True,
            timeout=TIMEOUT,
        )
        event = json.loads(result.stdout)
        if not isinstance(event, dict) or not event.get("id"):
            raise ValueError("missing event ID")
    except (OSError, subprocess.SubprocessError, ValueError):
        raise RuntimeError("nak could not sign a relay probe") from None
    return event


async def sign_auth_event(relay_url, challenge):
    return await asyncio.to_thread(
        sign_event, 22242, [["relay", relay_url], ["challenge", challenge]], ""
    )


async def relay_reply(discovery, websocket, relay_url, request, reply_id, types):
    """Wait for this request's reply, allowing a NIP-42 challenge in the meantime."""
    await websocket.send(json.dumps(request))
    while True:
        reply = await discovery.receive_with_auth(
            websocket, relay_url, TIMEOUT, request, sign_auth_event=sign_auth_event
        )
        if not isinstance(reply, list) or len(reply) < 2:
            continue
        if reply[0] not in types or reply[1] != reply_id:
            continue
        if reply[0] == "EVENT" and (
            len(reply) < 3 or not isinstance(reply[2], dict) or reply[2].get("kind") != KIND
        ):
            continue
        reason = None
        if reply[0] == "CLOSED" and len(reply) >= 3:
            reason = reply[2]
        elif reply[0] == "OK" and len(reply) >= 4 and reply[2] is False:
            reason = reply[3]
        if isinstance(reason, str) and reason.startswith("auth-required:"):
            continue
        return reply


async def supports_bitchat(discovery, relay_url):
    try:
        async with websockets.connect(
            relay_url, open_timeout=TIMEOUT, close_timeout=2, ping_interval=None
        ) as websocket:
            subscription = discovery.generate_subscription_id()
            read = await asyncio.wait_for(
                relay_reply(
                    discovery, websocket, relay_url,
                    ["REQ", subscription, {"kinds": [KIND], "limit": 1}],
                    subscription, {"EOSE", "EVENT", "CLOSED"},
                ),
                TIMEOUT,
            )
            if read[0] == "CLOSED":
                return False
            await websocket.send(json.dumps(["CLOSE", subscription]))

            event = await asyncio.to_thread(
                sign_event, KIND, [["n", "test"], ["g", "test"]],
                "test_" + secrets.token_hex(16),
            )
            write = await asyncio.wait_for(
                relay_reply(
                    discovery, websocket, relay_url,
                    ["EVENT", event], event["id"], {"OK"},
                ),
                TIMEOUT,
            )
            return len(write) >= 3 and write[2] is True
    except (OSError, ValueError, asyncio.TimeoutError, websockets.exceptions.WebSocketException):
        return False


async def filter_relays(relays, concurrency):
    discovery = NostrRelayDiscovery(relays[0])
    slots = asyncio.Semaphore(concurrency)

    async def check(relay_url):
        async with slots:
            return await supports_bitchat(discovery, relay_url)

    supported = await asyncio.gather(*(check(relay_url) for relay_url in relays))
    return [relay_url for relay_url, passed in zip(relays, supported) if passed]


def main():
    try:
        concurrency = int(os.environ.get("CONCURRENCY", "10"))
        if concurrency < 1:
            raise ValueError
    except ValueError:
        print("CONCURRENCY must be a positive integer.", file=sys.stderr)
        return 1

    relays = [line.strip() for line in sys.stdin if line.strip()]
    if not relays:
        return 0
    try:
        for relay_url in asyncio.run(filter_relays(relays, concurrency)):
            print(relay_url)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
