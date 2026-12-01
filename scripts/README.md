# Georelays Scripts

This directory contains utility scripts for analysis and visualization:

## track_relay_counts.py

Analyzes the git history of `nostr_relays.csv` and `relay_discovery_results.json` to track how BitChat-compatible and total functioning relay counts change over time.

### Features:
- Extracts the full available git history by default (over a year of daily snapshots), with optional `--days N` windowing
- Uses batched git object reads (and batch blob prefetching on `blob:none` partial clones)
- Deduplicates multiple commits on the same UTC day and marks extended collection gaps cleanly
- Plots daily counts alongside a 14-day moving average, summary KPIs, and peak/latest annotations
- Saves charts to `assets/bitchat_relay_count_chart.png` and `assets/total_relay_count_chart.png`

### Usage:
```bash
python3 scripts/track_relay_counts.py
# Optional: limit to a rolling 365-day window
python3 scripts/track_relay_counts.py --days 365
```

### Dependencies:
- `pandas`
- `matplotlib`
- `numpy`

## generate_relay_map.py

Reads `nostr_relays.csv` and generates the static world map, density heatmap, and interactive HTML map in `assets/`.

Both scripts are run automatically by GitHub Actions after each daily relay data update.
