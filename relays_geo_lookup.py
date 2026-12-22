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

def _load_geoip_ranges_csv(db_path: str) -> Tuple[List[int], List[int], List[Tuple[str, str]]]:
    """Parse GeoIP ranges with the stdlib CSV reader."""
    starts: List[int] = []
    ends: List[int] = []
    locations: List[Tuple[str, str]] = []
    with open(db_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            if len(row) < 9:
                continue
            try:
                start_ip = int(row[0])
                end_ip = int(row[1])
            except ValueError:
                continue
            lat = row[7]
            lon = row[8]
            if lat and lon:
                starts.append(start_ip)
                ends.append(end_ip)
                locations.append((lat, lon))
    return starts, ends, locations


def _load_geoip_ranges_arrow(db_path: str):
    """Parse GeoIP ranges with PyArrow, keeping coordinate text unchanged."""
    import pyarrow as pa
    import pyarrow.csv as pacsv
    import pyarrow.compute as pc

    table = pacsv.read_csv(
        db_path,
        read_options=pacsv.ReadOptions(autogenerate_column_names=True),
        convert_options=pacsv.ConvertOptions(
            include_columns=["f0", "f1", "f7", "f8"],
            column_types={
                "f0": pa.string(),
                "f1": pa.string(),
                "f7": pa.string(),
                "f8": pa.string(),
            },
        ),
    )
    start_col = table.column("f0")
    lat_col = table.column("f7")
    lon_col = table.column("f8")
    mask = pc.and_(
        pc.invert(pc.starts_with(start_col, "#")),
        pc.and_(
            pc.and_(pc.is_valid(lat_col), pc.not_equal(lat_col, "")),
            pc.and_(pc.is_valid(lon_col), pc.not_equal(lon_col, "")),
        ),
    )
    table = table.filter(mask)
    # Keep coordinates in Arrow columns. Building 3.6 million Python tuples
    # costs more than the CSV parse this path is meant to replace.
    starts = pc.cast(table.column("f0"), pa.int64()).to_numpy()
    ends = pc.cast(table.column("f1"), pa.int64()).to_numpy()
    return starts, ends, table.column("f7"), table.column("f8")


def _load_geoip_ranges(db_path: str):
    """Load GeoIP ranges, preferring PyArrow when it is installed."""
    try:
        import pyarrow.csv  # noqa: F401
    except ImportError:
        return _load_geoip_ranges_csv(db_path)
    try:
        return _load_geoip_ranges_arrow(db_path)
    except Exception:
        return _load_geoip_ranges_csv(db_path)


class GeoIPDatabase:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.starts = []
        self.ends = []
        self.locations = []
        self._lats = None
        self._lons = None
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
            # The CSV format is: start_ip_int, end_ip_int, country, state, city, ..., lat, lon
            # lat is column 7 and lon is column 8. City names can contain '#', so the
            # reader must not treat '#' as a comment marker.
            loaded = _load_geoip_ranges(self.db_path)
            self.starts, self.ends = loaded[0], loaded[1]
            if len(loaded) == 4:
                self._lats, self._lons = loaded[2], loaded[3]
                self.locations = []
            else:
                self.locations = loaded[2]
                self._lats = None
                self._lons = None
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
            if self._lats is not None:
                return (self._lats[matched_idx].as_py(), self._lons[matched_idx].as_py())
            return self.locations[matched_idx]
            
        return None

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


async def resolve_and_locate(
    url: str,
    raw_url: str,
    geo_db: GeoIPDatabase,
    *,
    strict_public: bool = False,
) -> Optional[Tuple[str, str, str]]:
    """Resolves URL and looks up Geo location."""
    if not is_safe_relay_input(raw_url, strict_public=strict_public):
        return None
    hostname = clean_url(url)
    if not hostname:
        return None
        
    try:
        # Async DNS resolution
        loop = asyncio.get_running_loop()
        # getaddrinfo returns list of (family, type, proto, canonname, sockaddr)
        # sockaddr is (address, port) for IPv4
        infos = await loop.getaddrinfo(hostname, None, family=socket.AF_INET)
        
        if not infos:
            return None
            
        resolved_ips = list(dict.fromkeys(info[4][0] for info in infos))
        if strict_public and any(not is_global_ip(ip) for ip in resolved_ips):
            return None

        # Pick the first allowed IPv4 address with known coordinates
        for ip in resolved_ips:
            loc = geo_db.lookup(ip)
            if loc:
                lat, lon = loc
                return (raw_url, lat, lon)
        return None
            
    except Exception:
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
    
    # Setup DB
    db = GeoIPDatabase(args.db)
    db.ensure_db_exists()
    db.load()
    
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
    
    # Process concurrently
    tasks = [
        resolve_and_locate(canonical, raw_url, db, strict_public=args.strict_public)
        for canonical, raw_url in selected_urls.items()
    ]
    results = await asyncio.gather(*tasks)
    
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
