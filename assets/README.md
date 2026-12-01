# Georelays Assets

This directory contains generated visuals for the Georelays project:

## bitchat_relay_count_chart.png

Time-series chart tracking the daily count and 14-day moving average of BitChat-compatible relays (supporting kind 20000 events) from the git history of `nostr_relays.csv`.

## total_relay_count_chart.png

Time-series chart tracking the daily count and 14-day moving average of all functioning Nostr relays from the git history of `relay_discovery_results.json`.

## relay_locations_static.png / relay_locations_heatmap.png / relay_locations_interactive.html

Static map, density heatmap, and interactive Leaflet map of geolocated BitChat-compatible relays generated from `nostr_relays.csv`.

These assets are automatically regenerated daily by GitHub Actions. The relay count charts cover the full available repository history (over a year of daily snapshots).
