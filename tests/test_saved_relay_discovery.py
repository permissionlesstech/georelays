import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from nostr_relay_discovery import NostrRelayDiscovery


class SavedRelayDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def refresh(self, saved, passing):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "relay_discovery_results.json"
            output.write_text(json.dumps({"functioning_relays": saved}))
            discovery = NostrRelayDiscovery(
                saved[0], max_depth=0, output_file=output, batch_size=1
            )
            discovery.test_relays_connections = AsyncMock(
                side_effect=lambda batch: {url: url in passing for url in batch}
            )

            found = await discovery.discover_relays()
            discovery.save_results()
            data = json.loads(output.read_text())

        self.assertEqual(set(data["functioning_relays"]), found)
        self.assertEqual(data["statistics"]["functioning_relays_count"], len(found))
        self.assertEqual(discovery.stats.functioning_relays, len(found))
        return found, discovery.test_relays_connections

    async def test_prefers_bare_url_when_both_spellings_pass(self):
        bare = "wss://relay.example"
        explicit = "wss://relay.example:443"
        nondefault = "wss://relay.example:8443"
        saved = [explicit, bare, explicit, nondefault]
        found, probe = await self.refresh(saved, set(saved))

        self.assertEqual(found, {bare, nondefault})
        self.assertEqual(
            [call.args[0] for call in probe.await_args_list],
            [[explicit], [bare], [nondefault]],
        )

    async def test_keeps_explicit_port_when_bare_url_fails(self):
        bare = "wss://relay.example"
        explicit = "wss://relay.example:443"
        found, _ = await self.refresh([bare, explicit], {explicit})
        self.assertEqual(found, {explicit})
