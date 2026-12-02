# Project Organization

This project is organized as follows:

## Core Files
- `nostr_net.py` - Shared async DNS, TLS, NIP-01/NIP-42 signing, and BitChat WebSocket verification utilities
- `nostr_relay_discovery.py` - Async worker-pool Python script for discovering functioning Nostr relays (with optional inline BitChat verification)
- `filter_bitchat_relays.py` - High-concurrency async Python script to filter relays for BitChat (kind 20000 read+write) capability
- `filter_bitchat_relays.sh` - Shell wrapper invoking `filter_bitchat_relays.py` with legacy stdin/stdout and env-var compatibility
- `relays_geo_lookup.py` - Python script to geolocate relay servers
- `nostr_relays.csv` - Geolocated BitChat-compatible relays
- `relay_discovery_results.json` - Full functioning relay discovery output

## Directories
- `/assets` - Contains generated images and interactive visuals
  - `bitchat_relay_count_chart.png` - Historical BitChat-compatible relay count chart
  - `total_relay_count_chart.png` - Historical total functioning relay count chart
  - `relay_locations_static.png` - Global map of BitChat-compatible relays
  - `relay_locations_heatmap.png` - Global relay density heatmap
  - `relay_locations_interactive.html` - Interactive clustered relay map
- `/scripts` - Utility scripts for analysis and visualization
  - `track_relay_counts.py` - Script for analyzing historical relay count trends
  - `generate_relay_map.py` - Script for generating world maps and heatmaps
- `/.github/workflows` - GitHub Actions workflow definitions
  - `update-relay-data.yml` - Runs daily at 6:00 AM UTC to update relay data
  - `relay-count-tracker.yml` - Runs after the data update to regenerate historical trend charts
  - `relay-maps.yml` - Runs after chart tracking to regenerate location maps
