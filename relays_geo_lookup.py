#!/usr/bin/env python3
import sys
import os
import csv
import gzip
import urllib.request
import shutil
import socket
import struct
import bisect
import asyncio
import re
import argparse
from typing import List, Tuple, Optional, Dict
from urllib.parse import urlsplit

from nostr_net import (
    has_disallowed_control_chars,
    is_global_ip,
    normalize_strict_relay_url,
)

# Characters never permitted in a serialized relay URL written to nostr_relays.csv.
_DISALLOWED_CSV_URL_CHARS = frozenset(' \t\r\n"\'<>`$\\;,')
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")

# Configuration
DB_URL = "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4-num.csv.gz"
DB_FILENAME_GZ = "dbip-city-ipv4-num.csv.gz"
DB_FILENAME = "dbip-city-ipv4-num.csv"

class GeoIPDatabase:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.starts = []
        self.ends = []
        self.locations = []
        self.loaded = False

    def ensure_db_exists(self):
        """Downloads and extracts the database if it doesn't exist."""
        if os.path.exists(self.db_path):
            return

        print(f"Database not found at {self.db_path}. Downloading...")
        try:
            # Download
            urllib.request.urlretrieve(DB_URL, DB_FILENAME_GZ)
            
            # Extract
            print("Extracting database...")
            with gzip.open(DB_FILENAME_GZ, 'rb') as f_in:
                with open(self.db_path, 'wb') as f_out:
                    shutil.copyfileobj(f_in, f_out)
            
            # Cleanup gz
            os.remove(DB_FILENAME_GZ)
            print("Database ready.")
        except Exception as e:
            print(f"Error setting up database: {e}")
            sys.exit(1)

    def load(self):
        """Loads the CSV database into memory."""
        if not os.path.exists(self.db_path):
            self.ensure_db_exists()

        print("Loading GeoIP database into memory...")
        try:
            # The CSV format is expected to be: start_ip_int, end_ip_int, country, state, city, ..., lat, lon
            # Based on the bash script, lat is col 7 (index 7) and lon is col 8 (index 8) if split by comma?
            # Bash script:
            # start=f[0], end=f[1]
            # lat=f[7], lon=f[8] (indices are 0-based)
            
            self.starts = []
            self.ends = []
            self.locations = []
            
            with open(self.db_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)
                for row in reader:
                    if not row or row[0].startswith('#'):
                        continue
                    if len(row) < 9: # We need at least up to index 8
                        continue
                        
                    try:
                        start_ip = int(row[0])
                        end_ip = int(row[1])
                        lat = row[7]
                        lon = row[8]
                        
                        if lat and lon:
                            self.starts.append(start_ip)
                            self.ends.append(end_ip)
                            self.locations.append((lat, lon))
                    except ValueError:
                        continue
                        
            self.loaded = True
            print(f"Loaded {len(self.starts)} IP ranges.")
        except Exception as e:
            print(f"Error loading database: {e}")
            sys.exit(1)

    def lookup(self, ip_str: str) -> Optional[Tuple[str, str]]:
        """Binary search for the IP."""
        try:
            # Convert IP to integer
            packed = socket.inet_aton(ip_str)
            ip_num = struct.unpack("!L", packed)[0]
        except socket.error:
            return None

        # Binary search
        # bisect_right returns an insertion point i, such that all e in a[:i] have e <= x
        # We want to find a range where start <= ip <= end
        # Since the list is sorted by start_ip, we find the first start_ip > ip_num, then check the previous range
        
        idx = bisect.bisect_right(self.starts, ip_num)
        
        if idx == 0:
            return None
            
        # Check the range at idx - 1
        matched_idx = idx - 1
        if self.starts[matched_idx] <= ip_num <= self.ends[matched_idx]:
            return self.locations[matched_idx]
            
        return None

    def lookup_many(self, ips: List[str]) -> Dict[str, Tuple[str, str]]:
        """Resolve a batch of IPv4 strings in a single streaming scan of the CSV.

        Avoids loading millions of unused IP ranges into memory and stops
        scanning as soon as every target IP has been passed.
        """
        targets: Dict[int, List[str]] = {}
        for ip_str in ips:
            try:
                ip_num = struct.unpack("!L", socket.inet_aton(ip_str))[0]
            except socket.error:
                continue
            bucket = targets.get(ip_num)
            if bucket is None:
                targets[ip_num] = [ip_str]
            elif ip_str not in bucket:
                bucket.append(ip_str)

        if not targets:
            return {}

        if self.loaded:
            results: Dict[str, Tuple[str, str]] = {}
            for ip_num, ip_list in targets.items():
                idx = bisect.bisect_right(self.starts, ip_num)
                if idx > 0 and self.starts[idx - 1] <= ip_num <= self.ends[idx - 1]:
                    loc = self.locations[idx - 1]
                    for ip_str in ip_list:
                        results[ip_str] = loc
            return results

        if not os.path.exists(self.db_path):
            self.ensure_db_exists()

        sorted_nums = sorted(targets)
        ti = 0
        tn = len(sorted_nums)
        next_target = sorted_nums[0]
        results = {}

        with open(self.db_path, 'rb') as f:
            for line in f:
                if not line or line[0:1] == b'#':
                    continue
                c1 = line.find(b',')
                if c1 <= 0:
                    continue
                c2 = line.find(b',', c1 + 1)
                if c2 <= c1:
                    continue
                try:
                    end_ip = int(line[c1 + 1:c2])
                except ValueError:
                    continue
                if end_ip < next_target:
                    continue
                try:
                    start_ip = int(line[:c1])
                except ValueError:
                    continue
                while ti < tn and next_target < start_ip:
                    ti += 1
                    if ti < tn:
                        next_target = sorted_nums[ti]
                if ti >= tn:
                    break
                if next_target <= end_ip:
                    row = next(csv.reader([line.decode('utf-8', errors='replace')]))
                    if len(row) >= 9 and row[7] and row[8]:
                        loc = (row[7], row[8])
                        while ti < tn and next_target <= end_ip:
                            for ip_str in targets[next_target]:
                                results[ip_str] = loc
                            ti += 1
                            if ti < tn:
                                next_target = sorted_nums[ti]
                        if ti >= tn:
                            break
        return results

def clean_url(url: str) -> str:
    """Extracts hostname from a Relay URL."""
    # Remove protocol
    url = re.sub(r'^wss?://', '', url)
    return re.split(r'[:/?#]', url, maxsplit=1)[0]

def canonical_relay_url(url: str) -> str:
    """Drop the scheme's default port for comparison. Scheme-less inputs use WSS."""
    url = url.strip()
    scheme = ''
    rest = url
    match = re.match(r'^(wss?://)(.*)$', url, flags=re.IGNORECASE)
    if match:
        scheme, rest = match.group(1).lower(), match.group(2)
    host = re.split(r'[/?#]', rest, maxsplit=1)[0]
    path = rest[len(host):]
    default_port = ':80' if scheme == 'ws://' else ':443'
    return scheme + host.removesuffix(default_port) + path

def is_safe_relay_input(url: str, *, strict_public: bool = False) -> bool:
    """Validate an input relay URL before geolocation and CSV emission.

    Always blocks control characters, whitespace, quotes, HTML/template chars,
    shell metacharacters, CSV formula prefixes (=,+,-,@), and out-of-range
    ports. When ``strict_public=True`` (used in CI), additionally enforces the
    strict public DNS / no-path / wss-or-bare-host BitChat contract.
    """
    if not url or not isinstance(url, str):
        return False
    stripped = url.strip()
    if not stripped or not stripped.isascii() or has_disallowed_control_chars(stripped):
        return False
    if stripped[0] in _CSV_FORMULA_PREFIXES:
        return False
    if any(ch in _DISALLOWED_CSV_URL_CHARS for ch in stripped):
        return False

    if strict_public:
        return bool(
            normalize_strict_relay_url(
                stripped, allow_private=False, allow_schemeless=True
            )
        )

    candidate = stripped if "://" in stripped else f"wss://{stripped}"
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return False

    if parsed.scheme.lower() not in ("wss", "ws"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.query or parsed.fragment or "?" in stripped or "#" in stripped or "@" in stripped:
        return False
    if not parsed.hostname:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    return True


async def resolve_ips(
    url: str,
    raw_url: str,
    *,
    strict_public: bool = False,
) -> Optional[Tuple[str, List[str]]]:
    """Resolves URL to deduplicated allowed IPv4 addresses."""
    if not is_safe_relay_input(raw_url, strict_public=strict_public):
        return None
    hostname = clean_url(url)
    if not hostname:
        return None

    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(hostname, None, family=socket.AF_INET)
        if not infos:
            return None
        resolved_ips = list(dict.fromkeys(info[4][0] for info in infos))
        if strict_public and any(not is_global_ip(ip) for ip in resolved_ips):
            return None
        return (raw_url, resolved_ips)
    except Exception:
        return None


async def resolve_and_locate(
    url: str,
    raw_url: str,
    geo_db: GeoIPDatabase,
    *,
    strict_public: bool = False,
) -> Optional[Tuple[str, str, str]]:
    """Resolves URL and looks up Geo location."""
    resolved = await resolve_ips(url, raw_url, strict_public=strict_public)
    if not resolved:
        return None
    _, resolved_ips = resolved
    for ip in resolved_ips:
        loc = geo_db.lookup(ip)
        if loc:
            lat, lon = loc
            return (raw_url, lat, lon)
    return None

async def main():
    parser = argparse.ArgumentParser(description="Resolve Nostr relay URLs to Geo coordinates.")
    parser.add_argument("output_file", help="Path to output CSV file")
    parser.add_argument("--db", default=DB_FILENAME, help=f"Path to DB-IP CSV (default: {DB_FILENAME})")
    parser.add_argument("--input", help="Input file with relay URLs (one per line). Defaults to stdin if not provided.")
    parser.add_argument(
        "--strict-public",
        action="store_true",
        help="Enforce strict public DNS hostnames, no paths, and globally routable IPv4 addresses",
    )
    
    # We parse args manually if we want to support the simple "$0 output.csv" usage 
    # while also supporting flags, but argparse handles it well.
    # If the user runs `script.py output.csv`, it matches the positional arg.
    
    args = parser.parse_args()
    
    # Setup DB (stream only matching IP ranges after DNS resolution)
    db = GeoIPDatabase(args.db)
    db.ensure_db_exists()
    
    # Read URLs
    urls = []
    if args.input:
        if os.path.exists(args.input):
            with open(args.input, 'r') as f:
                urls = [line.strip() for line in f if line.strip()]
    else:
        # Read from stdin
        if not sys.stdin.isatty():
            urls = [line.strip() for line in sys.stdin if line.strip()]
    
    if not urls:
        print("No URLs provided via input file or stdin.")
        return

    selected_urls = {}
    rejected_count = 0
    for url in urls:
        if not is_safe_relay_input(url, strict_public=args.strict_public):
            rejected_count += 1
            continue
        canonical = canonical_relay_url(url)
        # Keep a passing input spelling. Prefer the form without the default port when present.
        if canonical and (canonical not in selected_urls or url.lower() == canonical.lower()):
            selected_urls[canonical] = url

    if rejected_count:
        print(f"Rejected {rejected_count} invalid or unsafe relay URLs.")
    if len(selected_urls) != len(urls) - rejected_count:
        print(f"Collapsed {(len(urls) - rejected_count) - len(selected_urls)} duplicate relay URLs.")

    print(f"Processing {len(selected_urls)} relays...")
    
    # Resolve DNS concurrently, then stream the GeoIP CSV once for only those IPs
    tasks = [
        resolve_ips(canonical, raw_url, strict_public=args.strict_public)
        for canonical, raw_url in selected_urls.items()
    ]
    resolved_entries = await asyncio.gather(*tasks)

    all_ips = [
        ip
        for entry in resolved_entries
        if entry
        for ip in entry[1]
    ]
    locations = db.lookup_many(all_ips)

    results = []
    for entry in resolved_entries:
        if not entry:
            results.append(None)
            continue
        raw_url, resolved_ips = entry
        matched = None
        for ip in resolved_ips:
            loc = locations.get(ip)
            if loc:
                lat, lon = loc
                matched = (raw_url, lat, lon)
                break
        results.append(matched)
    
    # Write Output
    success_count = 0
    with open(args.output_file, 'w', newline='') as f:
        # The bash script outputs: "Relay URL,Latitude,Longitude" header
        # And: url,lat,lon lines.
        # It creates the file fresh.
        writer = csv.writer(f)
        writer.writerow(["Relay URL", "Latitude", "Longitude"])
        
        for res in results:
            if res:
                url, lat, lon = res
                print(f"{url}: latitude={lat}, longitude={lon}")
                writer.writerow([url, lat, lon])
                success_count += 1
                
    print(f"Results written to {args.output_file}")
    print(f"Successfully resolved {success_count}/{len(selected_urls)} relays.")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(1)
