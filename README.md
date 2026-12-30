<div align="center">

# 🌍 GeoRelays

**Discover Nostr relays, check BitChat compatibility, and map where they live.**

From one seed relay to a geolocated, continuously updated dataset.

</div>

![Global distribution of BitChat-compatible Nostr relays](assets/relay_locations_static.png)

## What it does

GeoRelays follows the Nostr network outward from a seed relay, verifies which
relays respond, optionally tests them for BitChat support (kind `20000`), and
estimates their locations from IPv4 addresses.

The result is a small, scriptable pipeline:

| Stage | Tool | Result |
| --- | --- | --- |
| Discover | `nostr_relay_discovery.py` | Functioning relays in `relay_discovery_results.json` (and optional inline BitChat list via `--bitchat-output`) |
| Filter | `filter_bitchat_relays.py` | Relays that can read and write kind `20000` events |
| Locate | `relays_geo_lookup.py` | Coordinates in `nostr_relays.csv` |

## Quick start

Install the Python dependencies:

```bash
python3 -m pip install -r requirements.txt
```

Discover relays from a seed:

```bash
python3 nostr_relay_discovery.py wss://relay.damus.io
```

Discover relays and verify BitChat compatibility in a single pass (reusing the open WebSocket connections):

```bash
python3 nostr_relay_discovery.py wss://relay.damus.io --bitchat-output bitchat_relays.txt
sed 's|^wss://||' bitchat_relays.txt | python3 relays_geo_lookup.py nostr_relays.csv
```

Geolocate every functioning relay:

```bash
jq -r '.functioning_relays[]' relay_discovery_results.json \
  | python3 relays_geo_lookup.py nostr_relays.csv
```

Or run the standalone async BitChat filter as a Unix pipe (no external `nak` binary required):

```bash
jq -r '.functioning_relays[]' relay_discovery_results.json \
  | python3 filter_bitchat_relays.py \
  | python3 relays_geo_lookup.py nostr_relays.csv
```

The filter performs both a read and a test write over a single pipelined
WebSocket connection per relay, responding to NIP-42 authentication challenges
when required. It generates an ephemeral signing key by default. To test
membership-restricted relays, provide an authorized key (64-char hex or `nsec`)
via `NOSTR_SECRET_KEY`.

## How discovery works

Discovery performs an asynchronous worker-pool breadth-first search through
NIP-65 relay lists (kind `10002`, falling back to kind `3` follow lists when a
relay has few relay-list events). Each candidate is verified and crawled over a
single reused WebSocket connection with IPv4-first DNS caching and shared TLS
contexts; progress is saved periodically so longer runs remain useful.

NIP-42 authentication is supported with an ephemeral key by default. For
membership-restricted relays, provide an authorized 64-character hex (or `nsec`) key:

```bash
NOSTR_PRIVATE_KEY=<hex-secret> python3 nostr_relay_discovery.py <seed-relay>
```

Use `--max-depth`, `--concurrency` (or `--batch-size`), `--fetch-concurrency`,
`--timeout`, and `--bitchat-output` to tune the crawl. Run any Python script
with `--help` for the full command reference.

### Experimental incremental graph discovery (opt-in)

For repeated runs, the crawler can reuse observed NIP-65 relay relationships:

```bash
python3 nostr_relay_discovery.py wss://relay.damus.io \
  --graph-cache /tmp/georelays-graph.json.gz --bitchat-output bitchat_relays.txt
```

The cache is a bounded, versioned gzip snapshot of canonical public relay URLs,
not of liveness or BitChat compatibility. Every candidate still goes through the
usual fresh verification. Cached sources request a three-day overlapping delta;
full audits are staggered across seven days. Incomplete or limited responses
never advance the cursor, and sources requiring kind-3 fallback continue to
be full-crawled. Missing, invalid, stale or incompatible state falls back to
ordinary full discovery. The scheduled workflow does not enable this option.

Use a dedicated local cache path, do not commit it, and serialize runs sharing
that path. The cache is separated by explicitly supplied authentication identity
and should be treated as potentially sensitive if used with an authorized key.
With an ephemeral identity, any socket attempting NIP-42 authentication is
full-crawled without caching its edges. Delta queries conservatively retain
previous edges until a successful full audit, so removed announcements can
cause extra fresh probes. Finite overlap cannot guarantee discovery of arbitrary
backdated events; verify live coverage with periodic full-crawl comparisons
before enabling it in automation. Omit the flag to retain the original behavior.

A reproducible offline benchmark using the real worker pool and synthetic
production-sized graph is included:

```bash
python3 scripts/benchmark_graph_cache.py --candidates 3749 --repetitions 3
```

## Live snapshots

The dataset and visuals are refreshed daily by GitHub Actions, tracking the
full historical timeline (over a year of daily snapshots) with a 14-day
moving average.

![BitChat-compatible relay count over time](assets/bitchat_relay_count_chart.png)

![Total functioning relay count over time](assets/total_relay_count_chart.png)

For a closer look, open the
[interactive map](assets/relay_locations_interactive.html) or view the
[relay density heatmap](assets/relay_locations_heatmap.png).

## A note on location accuracy

Locations are estimates based on the DB-IP city database. GeoRelays currently
uses IPv4 only, selects the first resolved address with known coordinates, and
may identify a hosting provider or network point of presence rather than the
physical server. IPv6-only relays are skipped.

## Automation

The workflows in [`.github/workflows`](.github/workflows) run discovery,
filtering, geolocation, map generation, and history tracking. The generated
datasets and visuals are committed back to the repository automatically.

## Data attribution

Location data in `nostr_relays.csv` and `relay_discovery_results.json` is derived
from the [DB-IP city database](https://www.db-ip.com).
