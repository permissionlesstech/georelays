#!/usr/bin/env python3
"""
Pre-commit integrity validator for nostr_relays.csv.

Enforces the strict BitChat iOS / Android directory contract so a transient
crawl failure, DB-IP glitch, or hostile relay entry cannot be committed to
main and served live to BitChat clients or break iOS's weekly import gate.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import hashlib
import io
import math
from pathlib import Path
import re
import sys
import unicodedata

# Allow running directly as `python3 scripts/validate_relay_csv.py`
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from nostr_net import normalize_strict_relay_url

MAX_BYTES = 512 * 1024
MAX_ROWS = 5_000
MAX_UNIQUE_RELAYS = 5_000
MIN_UNIQUE_RELAYS = 50
MIN_BASELINE_FRACTION = 0.5
MAX_BASELINE_MULTIPLIER = 2.5
EXPECTED_HEADER = ("relay url", "latitude", "longitude")
ASCII_DECIMAL_PATTERN = re.compile(
    r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z"
)


class CSVValidationError(ValueError):
    """Raised when a candidate nostr_relays.csv fails integrity checks."""


@dataclass(frozen=True)
class CSVValidationSummary:
    data_rows: int
    unique_relays: int
    sha256: str


def _has_disallowed_control(text: str) -> bool:
    return any(
        unicodedata.category(ch) in {"Cc", "Cf"} and ch not in {"\r", "\n", "\t"}
        for ch in text
    )


def _validate_dataset(
    data: bytes,
    *,
    min_unique_relays: int = MIN_UNIQUE_RELAYS,
    max_bytes: int = MAX_BYTES,
    max_rows: int = MAX_ROWS,
    max_unique_relays: int = MAX_UNIQUE_RELAYS,
) -> tuple[CSVValidationSummary, dict[str, tuple[float, float]]]:
    if not data or len(data) > max_bytes:
        raise CSVValidationError(f"CSV must contain 1..{max_bytes} bytes")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CSVValidationError("CSV is not valid UTF-8") from exc

    if text.startswith("\ufeff"):
        raise CSVValidationError("UTF-8 BOM is not allowed")
    if _has_disallowed_control(text):
        raise CSVValidationError("CSV contains disallowed control characters")
    if '"' in text:
        raise CSVValidationError("quoted CSV fields are not allowed")

    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = next(reader, None)
    except csv.Error as exc:
        raise CSVValidationError("malformed CSV header") from exc

    if header is None:
        raise CSVValidationError("CSV is empty")
    normalized_header = tuple(col.strip().lower() for col in header)
    if normalized_header != EXPECTED_HEADER:
        raise CSVValidationError(
            f"unexpected CSV header {normalized_header!r}; expected {EXPECTED_HEADER!r}"
        )

    relays: dict[str, tuple[float, float]] = {}
    data_rows = 0
    try:
        for row in reader:
            if not row or all(not cell.strip() for cell in row):
                continue
            data_rows += 1
            if data_rows > max_rows:
                raise CSVValidationError(f"CSV exceeds {max_rows} data rows")
            if len(row) != 3:
                raise CSVValidationError(
                    f"row {reader.line_num} has {len(row)} columns (expected 3)"
                )

            raw_url, raw_lat, raw_lon = (cell.strip() for cell in row)
            if not raw_url or raw_url[0] in ("=", "+", "-", "@"):
                raise CSVValidationError(
                    f"row {reader.line_num} has invalid or formula-prefixed URL: {raw_url!r}"
                )
            if "://" in raw_url or "/" in raw_url:
                raise CSVValidationError(
                    f"row {reader.line_num} must be bare host[:port] without scheme or path: {raw_url!r}"
                )
            normalized = normalize_strict_relay_url(
                raw_url, allow_private=False, allow_schemeless=True
            )
            if not normalized:
                raise CSVValidationError(
                    f"row {reader.line_num} failed strict public DNS relay check: {raw_url!r}"
                )
            canonical_host = normalized.removeprefix("wss://")

            if not ASCII_DECIMAL_PATTERN.match(raw_lat):
                raise CSVValidationError(
                    f"row {reader.line_num} has non-numeric latitude: {raw_lat!r}"
                )
            if not ASCII_DECIMAL_PATTERN.match(raw_lon):
                raise CSVValidationError(
                    f"row {reader.line_num} has non-numeric longitude: {raw_lon!r}"
                )

            lat = float(raw_lat)
            lon = float(raw_lon)
            if not math.isfinite(lat) or not (-90.0 <= lat <= 90.0):
                raise CSVValidationError(
                    f"row {reader.line_num} latitude out of range: {lat}"
                )
            if not math.isfinite(lon) or not (-180.0 <= lon <= 180.0):
                raise CSVValidationError(
                    f"row {reader.line_num} longitude out of range: {lon}"
                )

            coords = (lat, lon)
            prev = relays.get(canonical_host)
            if prev is not None and prev != coords:
                raise CSVValidationError(
                    f"row {reader.line_num} has conflicting coordinates for {canonical_host}"
                )
            relays[canonical_host] = coords
            if len(relays) > max_unique_relays:
                raise CSVValidationError(
                    f"CSV exceeds {max_unique_relays} unique relays"
                )
    except csv.Error as exc:
        raise CSVValidationError(f"malformed CSV near line {reader.line_num}") from exc

    if len(relays) < min_unique_relays:
        raise CSVValidationError(
            f"CSV has only {len(relays)} unique relays (minimum is {min_unique_relays})"
        )

    summary = CSVValidationSummary(
        data_rows=data_rows,
        unique_relays=len(relays),
        sha256=hashlib.sha256(data).hexdigest(),
    )
    return summary, relays


def validate_csv_bytes(
    candidate: bytes,
    *,
    baseline: bytes | None = None,
    min_unique_relays: int = MIN_UNIQUE_RELAYS,
    min_baseline_fraction: float = MIN_BASELINE_FRACTION,
    max_baseline_multiplier: float = MAX_BASELINE_MULTIPLIER,
) -> CSVValidationSummary:
    """Validate candidate CSV bytes, optionally checking retention against baseline."""
    cand_summary, cand_relays = _validate_dataset(
        candidate, min_unique_relays=min_unique_relays
    )

    if baseline is not None and baseline.strip():
        base_summary, base_relays = _validate_dataset(baseline, min_unique_relays=1)
        min_allowed = math.ceil(base_summary.unique_relays * min_baseline_fraction)
        max_allowed = math.floor(base_summary.unique_relays * max_baseline_multiplier)

        if cand_summary.unique_relays < min_allowed:
            raise CSVValidationError(
                f"candidate lost too many relays ({cand_summary.unique_relays} < {min_allowed})"
            )
        if cand_summary.unique_relays > max_allowed:
            raise CSVValidationError(
                f"candidate grew suspiciously fast ({cand_summary.unique_relays} > {max_allowed})"
            )

        overlap = len(set(base_relays.keys()) & set(cand_relays.keys()))
        if overlap < min_allowed:
            raise CSVValidationError(
                f"candidate retained too few baseline hosts ({overlap} < {min_allowed})"
            )

    return cand_summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate nostr_relays.csv schema, strict hostnames, coordinates, and baseline retention."
    )
    parser.add_argument("--input", required=True, type=Path, help="Candidate CSV path")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional previous CSV path to enforce retention/delta bounds",
    )
    parser.add_argument(
        "--min-relays",
        type=int,
        default=MIN_UNIQUE_RELAYS,
        help=f"Minimum unique relays required (default: {MIN_UNIQUE_RELAYS})",
    )
    args = parser.parse_args(argv)

    try:
        candidate_bytes = args.input.read_bytes()
        baseline_bytes = (
            args.baseline.read_bytes()
            if args.baseline is not None and args.baseline.exists()
            else None
        )
        summary = validate_csv_bytes(
            candidate_bytes,
            baseline=baseline_bytes,
            min_unique_relays=args.min_relays,
        )
    except (OSError, CSVValidationError) as exc:
        print(f"CSV validation failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"Validated {summary.unique_relays} unique relays across "
        f"{summary.data_rows} rows (sha256={summary.sha256})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
