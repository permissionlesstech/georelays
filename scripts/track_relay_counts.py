#!/usr/bin/env python3
"""
Track Relay Count Changes

Analyzes the git history of relay data files to track how the number of
functioning Nostr relays and BitChat-compatible relays changes over time.
By default, gathers the full available repository history (over a year of
daily snapshots) and generates publication-grade time-series charts:

1. assets/bitchat_relay_count_chart.png - BitChat-compatible relays (nostr_relays.csv)
2. assets/total_relay_count_chart.png   - All functioning relays (relay_discovery_results.json)
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import math
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

import matplotlib

matplotlib.use("Agg")

from matplotlib.colors import to_rgb
import matplotlib.dates as mdates
import matplotlib.patches as mpatches
from matplotlib.path import Path as MplPath
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter
import numpy as np
import pandas as pd

NULL_OID = "0" * 40
DEFAULT_BITCHAT_FILE = "nostr_relays.csv"
DEFAULT_TOTAL_FILE = "relay_discovery_results.json"
DEFAULT_ROLLING_WINDOW = 14
GAP_BREAK_DAYS = 3
GAP_LABEL_MIN_FRAC = 0.045
PREFETCH_CHUNK_SIZE = 400


@dataclass(frozen=True)
class CommitBlob:
    """A single commit's timestamp and file blob object ID."""

    commit_hash: str
    committed_at: datetime
    blob_oid: str


@dataclass(frozen=True)
class ChartTheme:
    """Color palette for a relay count chart."""

    primary: str
    raw_line: str
    fill: str


BITCHAT_THEME = ChartTheme(
    primary="#0F766E",
    raw_line="#14B8A6",
    fill="#14B8A6",
)

TOTAL_THEME = ChartTheme(
    primary="#6D28D9",
    raw_line="#8B5CF6",
    fill="#8B5CF6",
)

TEXT_PRIMARY = "#0F172A"
TEXT_SECONDARY = "#475569"
TEXT_MUTED = "#64748B"
BORDER_COLOR = "#E2E8F0"
AXIS_LINE_COLOR = "#CBD5E1"
GRID_COLOR = "#E2E8F0"
GAP_FILL_COLOR = "#F1F5F9"
GAP_LINE_COLOR = "#94A3B8"
POSITIVE_COLOR = "#15803D"
NEGATIVE_COLOR = "#B91C1C"


def run_git(
    args: list[str],
    *,
    cwd: str | Path | None = None,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Run a git command and return raw bytes output."""
    cmd_env = os.environ.copy()
    if env:
        cmd_env.update(env)
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        input=input_bytes,
        capture_output=True,
        env=cmd_env,
        check=check,
    )


def is_shallow_repository(cwd: str | Path | None = None) -> bool:
    """Return True if the git repository is shallow."""
    res = run_git(["rev-parse", "--is-shallow-repository"], cwd=cwd, check=False)
    return res.returncode == 0 and res.stdout.strip() == b"true"


def get_promisor_remote(cwd: str | Path | None = None) -> str | None:
    """Return the promisor remote name if this is a partial clone, else None."""
    res = run_git(["config", "--get", "extensions.partialclone"], cwd=cwd, check=False)
    if res.returncode == 0:
        remote = res.stdout.decode("utf-8", errors="replace").strip()
        if remote:
            return remote

    res = run_git(
        ["config", "--get-regexp", r"^remote\..*\.promisor$"],
        cwd=cwd,
        check=False,
    )
    if res.returncode == 0:
        for line in res.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].lower() == "true":
                key_parts = parts[0].split(".")
                if len(key_parts) >= 3:
                    return ".".join(key_parts[1:-1])
    return None


def list_file_commit_blobs(
    file_path: str,
    *,
    cwd: str | Path | None = None,
    max_commits: int | None = None,
) -> list[CommitBlob]:
    """
    Collect commit hashes, UTC timestamps, and blob OIDs for all first-parent
    commits that created or modified `file_path`.
    """
    cmd = [
        "log",
        "--first-parent",
        "-m",
        "--format=COMMIT|%H|%cI",
        "--raw",
        "--no-abbrev",
    ]
    if max_commits is not None and max_commits > 0:
        cmd.extend(["-n", str(max_commits)])
    cmd.extend(["--", file_path])

    res = run_git(cmd, cwd=cwd)
    output = res.stdout.decode("utf-8", errors="replace")

    entries: list[CommitBlob] = []
    cur_hash: str | None = None
    cur_dt: datetime | None = None

    for line in output.splitlines():
        if line.startswith("COMMIT|"):
            _, commit_hash, iso_date = line.split("|", 2)
            cur_hash = commit_hash
            cur_dt = datetime.fromisoformat(iso_date.replace("Z", "+00:00")).astimezone(
                timezone.utc
            )
        elif line.startswith(":") and cur_hash is not None and cur_dt is not None:
            meta_and_paths = line[1:].split("\t")
            meta = meta_and_paths[0].split()
            if len(meta) < 5:
                continue
            new_oid = meta[3]
            status = meta[4]
            if new_oid == NULL_OID or status.startswith("D"):
                continue
            entries.append(
                CommitBlob(
                    commit_hash=cur_hash,
                    committed_at=cur_dt,
                    blob_oid=new_oid,
                )
            )
    return entries


def find_missing_oids(
    oids: Iterable[str],
    *,
    cwd: str | Path | None = None,
) -> list[str]:
    """Identify which blob OIDs are not yet present in the local git object store."""
    unique_oids = list(dict.fromkeys(oids))
    if not unique_oids:
        return []

    stdin_payload = ("\n".join(unique_oids) + "\n").encode("ascii")
    res = run_git(
        ["--no-lazy-fetch", "cat-file", "--batch-check=%(objectname) %(objecttype)"],
        cwd=cwd,
        input_bytes=stdin_payload,
        env={"GIT_NO_LAZY_FETCH": "1"},
        check=False,
    )
    if res.returncode != 0:
        res = run_git(
            ["cat-file", "--batch-check=%(objectname) %(objecttype)"],
            cwd=cwd,
            input_bytes=stdin_payload,
            env={"GIT_NO_LAZY_FETCH": "1"},
            check=False,
        )
        if res.returncode != 0:
            return unique_oids

    missing: list[str] = []
    for line in res.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "missing":
            missing.append(parts[0])
    return missing


def prefetch_missing_blobs(
    oids: Iterable[str],
    *,
    cwd: str | Path | None = None,
    chunk_size: int = PREFETCH_CHUNK_SIZE,
) -> int:
    """
    In a partial (blobless) clone, batch-fetch missing blobs from the promisor
    remote so subsequent `git cat-file --batch` reads run without per-object
    network round-trips.
    """
    remote = get_promisor_remote(cwd=cwd)
    if not remote:
        return 0

    missing = find_missing_oids(oids, cwd=cwd)
    if not missing:
        return 0

    for start in range(0, len(missing), chunk_size):
        chunk = missing[start : start + chunk_size]
        run_git(
            ["fetch", "--no-tags", "--no-write-fetch-head", remote, *chunk],
            cwd=cwd,
        )
    return len(missing)


def read_blobs_batch(
    oids: Iterable[str],
    *,
    cwd: str | Path | None = None,
) -> dict[str, bytes]:
    """Read multiple git blobs efficiently in a single `git cat-file --batch` call."""
    unique_oids = list(dict.fromkeys(oids))
    if not unique_oids:
        return {}

    stdin_payload = ("\n".join(unique_oids) + "\n").encode("ascii")
    res = run_git(["cat-file", "--batch"], cwd=cwd, input_bytes=stdin_payload)
    buf = res.stdout

    blobs: dict[str, bytes] = {}
    pos = 0
    total_len = len(buf)

    for requested_oid in unique_oids:
        if pos >= total_len:
            break
        nl = buf.index(b"\n", pos)
        header = buf[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1

        parts = header.split()
        if len(parts) >= 2 and parts[1] == "missing":
            continue
        if len(parts) < 3:
            continue

        obj_type = parts[1]
        size = int(parts[2])
        content = buf[pos : pos + size]
        pos += size + 1  # skip trailing LF written by git cat-file --batch

        if obj_type == "blob":
            blobs[requested_oid] = content

    return blobs


def parse_bitchat_csv_count(content: bytes) -> int:
    """Count non-empty data rows in a nostr_relays.csv blob (excluding header)."""
    text = content.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(text))
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return 0
    first_cell = rows[0][0].strip().lower()
    if "relay" in first_cell or "url" in first_cell:
        return max(0, len(rows) - 1)
    return len(rows)


def parse_total_json_count(content: bytes) -> int:
    """Count functioning_relays entries in a relay_discovery_results.json blob."""
    try:
        data = json.loads(content.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return 0
    relays = data.get("functioning_relays")
    return len(relays) if isinstance(relays, list) else 0


def build_daily_series(
    entries: list[CommitBlob],
    blobs: dict[str, bytes],
    parser: Callable[[bytes], int],
    *,
    days: int | None = None,
) -> pd.DataFrame:
    """
    Parse blobs into a sorted daily UTC DataFrame with columns ['date', 'count', 'commit'].
    When multiple commits modify the file on the same UTC day, keeps the latest
    settled snapshot of that day.
    """
    records = []
    for entry in entries:
        raw = blobs.get(entry.blob_oid)
        if raw is None:
            continue
        count = parser(raw)
        if count > 0:
            records.append(
                {
                    "timestamp": entry.committed_at,
                    "date": pd.Timestamp(entry.committed_at.date()),
                    "commit": entry.commit_hash,
                    "count": int(count),
                }
            )

    if not records:
        return pd.DataFrame(columns=["date", "count", "commit"])

    df = pd.DataFrame(records).sort_values("timestamp")
    daily = df.groupby("date", as_index=False).last()[["date", "count", "commit"]]
    daily = daily.sort_values("date").reset_index(drop=True)

    if days is not None and days > 0 and not daily.empty:
        cutoff = daily["date"].max() - pd.Timedelta(days=days)
        daily = daily[daily["date"] >= cutoff].reset_index(drop=True)

    return daily


def prepare_plotting_series(
    daily_df: pd.DataFrame,
    *,
    rolling_window: int = DEFAULT_ROLLING_WINDOW,
    gap_break_days: int = GAP_BREAK_DAYS,
) -> tuple[pd.DataFrame, list[tuple[pd.Timestamp, pd.Timestamp, int]]]:
    """
    Reindex daily counts onto a complete calendar, compute a trailing rolling
    average, mask out extended missing-data gaps, and return detected gaps.

    Returns:
        (calendar_df, gaps) where each gap is (prev_valid_date, next_valid_date, missing_days).
    """
    if daily_df.empty:
        return pd.DataFrame(), []

    df = daily_df.sort_values("date").reset_index(drop=True)
    full_index = pd.date_range(df["date"].iloc[0], df["date"].iloc[-1], freq="D")
    cal = df.set_index("date")[["count"]].reindex(full_index)
    cal.index.name = "date"

    valid_dates = df["date"].tolist()
    gaps: list[tuple[pd.Timestamp, pd.Timestamp, int]] = []
    gap_mask = pd.Series(False, index=full_index)

    for prev_date, next_date in zip(valid_dates, valid_dates[1:]):
        delta_days = (next_date - prev_date).days
        missing_days = delta_days - 1
        if delta_days > gap_break_days:
            gaps.append((prev_date, next_date, missing_days))
            inner = (full_index > prev_date) & (full_index < next_date)
            gap_mask |= inner

    # Bridge tiny 1-2 day missed runs, leave extended gaps cleanly broken
    cal["plot_count"] = cal["count"].interpolate(method="time", limit=gap_break_days - 1)
    cal.loc[gap_mask, "plot_count"] = np.nan

    cal["rolling_avg"] = (
        cal["count"].rolling(window=rolling_window, min_periods=1).mean()
    )
    cal.loc[gap_mask, "rolling_avg"] = np.nan
    cal.loc[cal["plot_count"].isna(), "rolling_avg"] = np.nan

    return cal.reset_index(), gaps


def compute_summary_metrics(
    daily_df: pd.DataFrame,
    *,
    peer_total_df: pd.DataFrame | None = None,
) -> dict[str, object]:
    """Compute header KPI statistics from a daily series."""
    latest_row = daily_df.iloc[-1]
    latest_date: pd.Timestamp = latest_row["date"]
    latest_count = int(latest_row["count"])

    first_row = daily_df.iloc[0]
    first_date: pd.Timestamp = first_row["date"]
    span_days = int((latest_date - first_date).days)

    # Prefer 1-year change when >= ~11 months of history is present
    target_1y = latest_date - pd.Timedelta(days=365)
    diffs_1y = (daily_df["date"] - target_1y).abs()
    nearest_1y_idx = int(diffs_1y.idxmin())
    nearest_1y_gap = int(diffs_1y.loc[nearest_1y_idx].days)

    if span_days >= 330 and nearest_1y_gap <= 21:
        ref_row = daily_df.loc[nearest_1y_idx]
        change_label = "1-YEAR CHANGE"
    else:
        ref_row = first_row
        change_label = "PERIOD CHANGE"

    ref_count = int(ref_row["count"])
    delta = latest_count - ref_count
    pct_change = (delta / ref_count * 100.0) if ref_count > 0 else 0.0

    peak_idx = int(daily_df["count"].idxmax())
    peak_row = daily_df.loc[peak_idx]
    peak_count = int(peak_row["count"])
    peak_date: pd.Timestamp = peak_row["date"]

    low_idx = int(daily_df["count"].idxmin())
    low_row = daily_df.loc[low_idx]
    low_count = int(low_row["count"])
    low_date: pd.Timestamp = low_row["date"]

    recent_cutoff = latest_date - pd.Timedelta(days=29)
    recent_30d = daily_df[daily_df["date"] >= recent_cutoff]["count"]
    avg_30d = float(recent_30d.mean()) if not recent_30d.empty else float(latest_count)

    share_pct: float | None = None
    if peer_total_df is not None and not peer_total_df.empty:
        peer_match = peer_total_df[peer_total_df["date"] == latest_date]
        if not peer_match.empty:
            total_val = int(peer_match.iloc[-1]["count"])
            if total_val > 0:
                share_pct = latest_count / total_val * 100.0

    return {
        "latest_date": latest_date,
        "latest_count": latest_count,
        "first_date": first_date,
        "span_days": span_days,
        "observations": len(daily_df),
        "change_label": change_label,
        "delta": delta,
        "pct_change": pct_change,
        "peak_count": peak_count,
        "peak_date": peak_date,
        "low_count": low_count,
        "low_date": low_date,
        "avg_30d": avg_30d,
        "share_pct": share_pct,
    }


def compute_nice_y_axis(
    min_val: int,
    max_val: int,
    max_intervals: int = 6,
) -> tuple[float, float, list[float]]:
    """
    Compute clean rounded Y-axis ticks and bounds so the top gridline sits
    flush at `y_max` with comfortable headroom above the data peak.
    """
    if min_val <= 0.78 * max_val:
        y_min = 0.0
    else:
        spread = max(max_val - min_val, 10)
        y_min = max(0.0, float(min_val - spread * 0.4))

    raw_top = max(max_val * 1.10, max_val + 20)
    raw_span = max(raw_top - y_min, 10.0)
    approx_step = raw_span / max_intervals

    magnitude = 10 ** math.floor(math.log10(approx_step))
    nice_multiples = (1.0, 2.0, 2.5, 5.0, 10.0, 20.0)
    chosen_step = magnitude
    chosen_min = 0.0
    chosen_max = raw_top

    for mult in nice_multiples:
        candidate = mult * magnitude
        c_min = math.floor(y_min / candidate) * candidate
        c_max = math.ceil(raw_top / candidate) * candidate
        intervals = int(round((c_max - c_min) / candidate))
        if intervals <= max_intervals:
            chosen_step = candidate
            chosen_min = c_min
            chosen_max = c_max
            break

    ticks: list[float] = []
    val = chosen_min
    while val <= chosen_max + 1e-6:
        ticks.append(val)
        val += chosen_step

    return chosen_min, chosen_max, ticks


def _format_month_day(dt: datetime | pd.Timestamp) -> str:
    return f"{dt.strftime('%b')} {dt.day}"


def _format_full_date(dt: datetime | pd.Timestamp) -> str:
    return f"{dt.strftime('%b')} {dt.day}, {dt.year}"


def _build_date_axis_formatter(
    tick_locs: list[float],
    span_days: int,
) -> Callable[[float, int], str]:
    """
    Format horizontal date ticks cleanly: show the year on the first visible
    tick and whenever the year changes, avoiding diagonal rotated labels.
    """
    tick_dates = [mdates.num2date(loc) for loc in tick_locs]
    all_jan_first = bool(tick_dates) and all(
        dt.month == 1 and dt.day == 1 for dt in tick_dates
    )
    show_year_indices: set[int] = set()
    prev_year: int | None = None

    for idx, dt in enumerate(tick_dates):
        if prev_year is None or dt.year != prev_year:
            show_year_indices.add(idx)
            prev_year = dt.year

    def _fmt(val: float, pos: int) -> str:
        dt = mdates.num2date(val)
        if all_jan_first:
            return str(dt.year)
        if span_days <= 90:
            if pos in show_year_indices:
                return f"{_format_month_day(dt)}\n{dt.year}"
            return _format_month_day(dt)
        if pos in show_year_indices:
            return f"{dt.strftime('%b')}\n{dt.year}"
        return dt.strftime("%b")

    return _fmt


def _draw_gradient_area(
    ax: plt.Axes,
    dates: pd.Series,
    values: pd.Series,
    y_min: float,
    y_max: float,
    color: str,
    top_alpha: float = 0.16,
    bottom_alpha: float = 0.01,
) -> None:
    """
    Draw a soft vertical alpha-gradient fill beneath contiguous valid segments
    of `(dates, values)`, fading smoothly down to `y_min`.
    """
    r, g, b = to_rgb(color)
    grad = np.zeros((128, 1, 4), dtype=float)
    grad[:, 0, 0] = r
    grad[:, 0, 1] = g
    grad[:, 0, 2] = b
    grad[:, 0, 3] = np.linspace(bottom_alpha, top_alpha, 128)

    x_nums = mdates.date2num(dates.to_numpy())
    y_vals = values.to_numpy(dtype=float)
    valid = ~np.isnan(y_vals)

    # Split into contiguous valid segments so gaps remain cleanly unfilled
    idx = 0
    n = len(valid)
    while idx < n:
        if not valid[idx]:
            idx += 1
            continue
        start = idx
        while idx < n and valid[idx]:
            idx += 1
        end = idx
        if end - start < 2:
            continue

        seg_x = x_nums[start:end]
        seg_y = y_vals[start:end]
        verts = np.vstack(
            [
                np.column_stack([seg_x, seg_y]),
                [[seg_x[-1], y_min], [seg_x[0], y_min], [seg_x[0], seg_y[0]]],
            ]
        )
        clip_patch = mpatches.PathPatch(
            MplPath(verts), facecolor="none", edgecolor="none"
        )
        ax.add_patch(clip_patch)

        im = ax.imshow(
            grad,
            aspect="auto",
            origin="lower",
            extent=[seg_x[0], seg_x[-1], y_min, y_max],
            zorder=1,
            interpolation="bicubic",
        )
        im.set_clip_path(clip_patch)


def _format_span_subtitle(
    first_date: pd.Timestamp,
    latest_date: pd.Timestamp,
    observations: int,
) -> str:
    start_str = _format_full_date(first_date)
    end_str = _format_full_date(latest_date)
    return f"{start_str} – {end_str} · {observations:,} daily snapshots"


def create_chart(
    daily_df: pd.DataFrame,
    *,
    title: str,
    subtitle_prefix: str,
    source_file: str,
    output_path: str | Path,
    theme: ChartTheme,
    rolling_window: int = DEFAULT_ROLLING_WINDOW,
    x_bounds: tuple[pd.Timestamp, pd.Timestamp] | None = None,
    peer_total_df: pd.DataFrame | None = None,
    dpi: int = 200,
) -> dict[str, object] | None:
    """Render and save a clean, publication-grade time-series chart."""
    if daily_df.empty:
        print(f"No data found to generate '{title}' chart", file=sys.stderr)
        return None

    cal_df, gaps = prepare_plotting_series(daily_df, rolling_window=rolling_window)
    metrics = compute_summary_metrics(daily_df, peer_total_df=peer_total_df)

    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["DejaVu Sans", "Liberation Sans", "Arial"],
            "axes.edgecolor": AXIS_LINE_COLOR,
            "axes.linewidth": 0.9,
        }
    )

    fig = plt.figure(figsize=(12.0, 5.2), facecolor="#FFFFFF")
    # Fixed subplot box keeps stacked README charts pixel-aligned vertically
    ax = fig.add_axes([0.072, 0.160, 0.848, 0.545], facecolor="#FFFFFF")

    # Subtle outer border so charts read cleanly on both GitHub light & dark themes
    fig.patches.append(
        mpatches.FancyBboxPatch(
            (0.004, 0.008),
            0.992,
            0.984,
            boxstyle="round,pad=0.0,rounding_size=0.012",
            transform=fig.transFigure,
            facecolor="none",
            edgecolor=BORDER_COLOR,
            linewidth=1.1,
            zorder=10,
        )
    )

    # --- Header: Title + Subtitle (left) ---
    fig.text(
        0.032,
        0.916,
        title,
        fontsize=15.0,
        fontweight="bold",
        color=TEXT_PRIMARY,
        ha="left",
        va="top",
    )
    span_text = _format_span_subtitle(
        metrics["first_date"], metrics["latest_date"], metrics["observations"]
    )
    fig.text(
        0.032,
        0.848,
        f"{subtitle_prefix} · {span_text}",
        fontsize=9.3,
        color=TEXT_MUTED,
        ha="left",
        va="top",
    )

    # --- Header: Right-aligned KPI strip (collision-proof for any magnitude) ---
    delta = int(metrics["delta"])
    pct_change = float(metrics["pct_change"])
    delta_color = POSITIVE_COLOR if delta >= 0 else NEGATIVE_COLOR
    delta_str = f"{delta:+,} ({pct_change:+.1f}%)"
    peak_month = metrics["peak_date"].strftime("%b '%y").upper()

    kpi_items: list[tuple[str, str, str, float]] = [
        ("LATEST", f"{metrics['latest_count']:,}", theme.primary, 14.2),
        (str(metrics["change_label"]), delta_str, delta_color, 11.4),
        (f"PEAK · {peak_month}", f"{metrics['peak_count']:,}", TEXT_PRIMARY, 12.2),
    ]
    if metrics["share_pct"] is not None:
        kpi_items.append(
            ("OF TOTAL", f"{metrics['share_pct']:.1f}%", TEXT_SECONDARY, 12.2)
        )
    else:
        kpi_items.append(
            ("30-DAY AVG", f"{metrics['avg_30d']:,.0f}", TEXT_SECONDARY, 12.2)
        )

    kpi_right_edges = [0.610, 0.778, 0.880, 0.968]
    for (label, value, color, val_size), x_right in zip(kpi_items, kpi_right_edges):
        fig.text(
            x_right,
            0.916,
            label,
            fontsize=7.5,
            fontweight="bold",
            color=TEXT_MUTED,
            ha="right",
            va="top",
        )
        fig.text(
            x_right,
            0.828,
            value,
            fontsize=val_size,
            fontweight="bold",
            color=color,
            ha="right",
            va="baseline",
        )

    # Header divider hairline
    fig.add_artist(
        plt.Line2D(
            [0.032, 0.968],
            [0.788, 0.788],
            transform=fig.transFigure,
            color=BORDER_COLOR,
            linewidth=0.9,
        )
    )

    # --- Y-axis bounds (clean nice ticks, top gridline flush with y_max) ---
    min_val = int(daily_df["count"].min())
    max_val = int(daily_df["count"].max())
    y_min, y_max, y_ticks = compute_nice_y_axis(min_val, max_val)
    ax.set_ylim(y_min, y_max)
    ax.set_yticks(y_ticks)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{int(round(v)):,}"))

    # --- X-axis bounds (shared across charts for vertical alignment) ---
    x_start = x_bounds[0] if x_bounds else metrics["first_date"]
    x_end = x_bounds[1] if x_bounds else metrics["latest_date"]
    total_span_days = max((x_end - x_start).days, 7)
    left_pad = pd.Timedelta(days=max(2, int(total_span_days * 0.015)))
    right_pad = pd.Timedelta(days=max(4, int(total_span_days * 0.028)))
    ax.set_xlim(x_start - left_pad, x_end + right_pad)

    # --- Grid & Spines ---
    ax.set_axisbelow(True)
    ax.yaxis.grid(True, color=GRID_COLOR, linewidth=0.8, linestyle="-")
    ax.xaxis.grid(False)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_visible(False)
    ax.spines["bottom"].set_color(AXIS_LINE_COLOR)
    ax.spines["bottom"].set_linewidth(0.9)
    ax.tick_params(axis="y", length=0, pad=8, labelsize=9.2, colors=TEXT_SECONDARY)

    # --- Clean horizontal date ticks with explicit start year & year transitions ---
    locator = mdates.AutoDateLocator(minticks=6, maxticks=9)
    ax.xaxis.set_major_locator(locator)
    x_lo, x_hi = ax.get_xlim()
    visible_ticks = [t for t in locator.tick_values(x_start - left_pad, x_end + right_pad) if x_lo <= t <= x_hi]
    ax.set_xticks(visible_ticks)
    ax.xaxis.set_major_formatter(
        FuncFormatter(_build_date_axis_formatter(visible_ticks, total_span_days))
    )
    ax.tick_params(
        axis="x",
        length=4,
        color=AXIS_LINE_COLOR,
        pad=6,
        labelsize=9.0,
        colors=TEXT_SECONDARY,
    )

    # --- Shaded extended gaps & dotted bridge connectors ---
    has_shaded_gap = False
    daily_lookup = daily_df.set_index("date")["count"]

    for prev_d, next_d, missing_days in gaps:
        has_shaded_gap = True
        prev_y = float(daily_lookup.loc[prev_d])
        next_y = float(daily_lookup.loc[next_d])

        ax.axvspan(
            prev_d,
            next_d,
            ymin=0.0,
            ymax=1.0,
            color=GAP_FILL_COLOR,
            alpha=0.92,
            zorder=0,
        )
        ax.plot(
            [prev_d, next_d],
            [prev_y, next_y],
            color=GAP_LINE_COLOR,
            linestyle=":",
            linewidth=1.2,
            alpha=0.85,
            zorder=2,
        )

        gap_frac = (next_d - prev_d).days / total_span_days
        if gap_frac >= GAP_LABEL_MIN_FRAC:
            mid_d = prev_d + (next_d - prev_d) / 2
            ax.text(
                mid_d,
                y_min + (y_max - y_min) * 0.04,
                f"No data\n({missing_days}d)",
                fontsize=7.6,
                color=TEXT_MUTED,
                ha="center",
                va="bottom",
                zorder=2,
            )

    # --- Soft vertical gradient fill + daily raw line + rolling trend line ---
    dates = cal_df["date"]
    plot_counts = cal_df["plot_count"]
    rolling_avg = cal_df["rolling_avg"]

    _draw_gradient_area(ax, dates, plot_counts, y_min, y_max, theme.fill)

    daily_handle = ax.plot(
        dates,
        plot_counts,
        color=theme.raw_line,
        linewidth=1.1,
        alpha=0.45,
        zorder=3,
        label="Daily snapshot",
    )[0]

    trend_handle = ax.plot(
        dates,
        rolling_avg,
        color=theme.primary,
        linewidth=2.3,
        solid_capstyle="round",
        zorder=4,
        label=f"{rolling_window}-day moving avg",
    )[0]

    # --- Peak annotation (smart collision avoidance with latest marker & gridlines) ---
    peak_date: pd.Timestamp = metrics["peak_date"]
    peak_count = int(metrics["peak_count"])
    latest_date: pd.Timestamp = metrics["latest_date"]
    latest_count = int(metrics["latest_count"])

    days_to_latest = (latest_date - peak_date).days
    peak_overlaps_latest = days_to_latest <= max(5, int(total_span_days * 0.018))
    peak_frac = (peak_date - x_start).days / total_span_days
    peak_near_right = peak_frac > 0.72
    peak_near_left = peak_frac < 0.25
    gap_right_of_peak = any(
        0 <= (prev_d - peak_date).days <= max(25, int(total_span_days * 0.08))
        for prev_d, _, _ in gaps
    )

    peak_y_frac = (peak_count - y_min) / max(y_max - y_min, 1.0)
    y_offset = 7 if peak_y_frac > 0.85 else 11

    if len(daily_df) >= 2:
        if not peak_overlaps_latest:
            ax.scatter(
                [peak_date],
                [peak_count],
                s=40,
                facecolor="#FFFFFF",
                edgecolor=theme.primary,
                linewidth=1.8,
                zorder=6,
            )

        if peak_overlaps_latest:
            xytext = (-24, y_offset + 1)
            ha = "right"
        elif peak_near_right or (gap_right_of_peak and not peak_near_left):
            xytext = (-10, y_offset)
            ha = "right"
        elif peak_near_left:
            xytext = (10, y_offset)
            ha = "left"
        else:
            xytext = (0, y_offset)
            ha = "center"

        ax.annotate(
            f"Peak {peak_count:,} · {_format_full_date(peak_date)}",
            xy=(peak_date, peak_count),
            xytext=xytext,
            textcoords="offset points",
            fontsize=8.3,
            fontweight="bold",
            color=TEXT_PRIMARY,
            ha=ha,
            va="bottom",
            bbox=dict(facecolor="#FFFFFF", edgecolor="none", pad=1.6, alpha=0.88),
            arrowprops=dict(
                arrowstyle="-",
                color=AXIS_LINE_COLOR,
                linewidth=0.9,
                shrinkA=2,
                shrinkB=5 if not peak_overlaps_latest else 7,
            ),
            zorder=7,
        )

    # --- Latest value marker + direct right-margin callout ---
    ax.scatter(
        [latest_date],
        [latest_count],
        s=60,
        facecolor=theme.primary,
        edgecolor="#FFFFFF",
        linewidth=2.0,
        zorder=8,
    )
    ax.annotate(
        f"{latest_count:,}",
        xy=(latest_date, latest_count),
        xytext=(10, 4),
        textcoords="offset points",
        fontsize=10.5,
        fontweight="bold",
        color=theme.primary,
        ha="left",
        va="center",
        annotation_clip=False,
        zorder=9,
    )
    ax.annotate(
        _format_month_day(latest_date),
        xy=(latest_date, latest_count),
        xytext=(10, -8),
        textcoords="offset points",
        fontsize=8.0,
        color=TEXT_MUTED,
        ha="left",
        va="center",
        annotation_clip=False,
        zorder=9,
    )

    # --- Inline legend tucked cleanly above the plot ---
    legend_handles = [daily_handle, trend_handle]
    if has_shaded_gap:
        legend_handles.append(
            mpatches.Patch(
                facecolor=GAP_FILL_COLOR,
                edgecolor=BORDER_COLOR,
                linewidth=0.8,
                label="Collection gap",
            )
        )
    ax.legend(
        handles=legend_handles,
        loc="upper left",
        bbox_to_anchor=(-0.008, 1.125),
        ncol=len(legend_handles),
        frameon=False,
        fontsize=8.6,
        handlelength=1.8,
        columnspacing=1.5,
        labelcolor=TEXT_SECONDARY,
    )

    # --- Clean footer ---
    fig.text(
        0.032,
        0.032,
        f"Source: git history of {source_file} (UTC daily snapshots)",
        fontsize=8.0,
        color=TEXT_MUTED,
        ha="left",
        va="bottom",
    )
    fig.text(
        0.968,
        0.032,
        f"Updated {latest_date.strftime('%Y-%m-%d')} UTC",
        fontsize=8.0,
        color=TEXT_MUTED,
        ha="right",
        va="bottom",
    )

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(
        output,
        dpi=dpi,
        facecolor=fig.get_facecolor(),
        pil_kwargs={"optimize": True},
    )
    plt.close(fig)
    return metrics


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate historical Nostr relay count trend charts from git history."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=0,
        help="Optional rolling window in days (0 = full available git history, default: 0).",
    )
    parser.add_argument(
        "--rolling-window",
        type=int,
        default=DEFAULT_ROLLING_WINDOW,
        help=f"Moving average window in days (default: {DEFAULT_ROLLING_WINDOW}).",
    )
    parser.add_argument(
        "--output-dir",
        default="assets",
        help="Directory to write generated PNG charts (default: assets).",
    )
    parser.add_argument(
        "--dpi",
        type=int,
        default=200,
        help="Output image DPI (default: 200).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    script_dir = Path(__file__).resolve().parent
    root_dir = script_dir.parent
    os.chdir(root_dir)

    if is_shallow_repository(cwd=root_dir):
        print(
            "Warning: repository is shallow; chart history may be incomplete. "
            "Use fetch-depth: 0 (with filter: blob:none) for full history.",
            file=sys.stderr,
        )

    bitchat_entries = list_file_commit_blobs(DEFAULT_BITCHAT_FILE, cwd=root_dir)
    total_entries = list_file_commit_blobs(DEFAULT_TOTAL_FILE, cwd=root_dir)

    all_oids = [e.blob_oid for e in bitchat_entries] + [e.blob_oid for e in total_entries]
    prefetched = prefetch_missing_blobs(all_oids, cwd=root_dir)
    if prefetched:
        print(f"Prefetched {prefetched} historical data blobs from remote")

    blobs = read_blobs_batch(all_oids, cwd=root_dir)

    days_window = args.days if args.days > 0 else None
    bitchat_df = build_daily_series(
        bitchat_entries, blobs, parse_bitchat_csv_count, days=days_window
    )
    total_df = build_daily_series(
        total_entries, blobs, parse_total_json_count, days=days_window
    )

    x_bounds: tuple[pd.Timestamp, pd.Timestamp] | None = None
    available_dfs = [df for df in (bitchat_df, total_df) if not df.empty]
    if available_dfs:
        x_start = min(df["date"].min() for df in available_dfs)
        x_end = max(df["date"].max() for df in available_dfs)
        x_bounds = (x_start, x_end)

    out_dir = Path(args.output_dir)
    bitchat_metrics = create_chart(
        bitchat_df,
        title="BitChat-Compatible Relays Over Time",
        subtitle_prefix="Kind 20000 read/write verified",
        source_file=DEFAULT_BITCHAT_FILE,
        output_path=out_dir / "bitchat_relay_count_chart.png",
        theme=BITCHAT_THEME,
        rolling_window=args.rolling_window,
        x_bounds=x_bounds,
        peer_total_df=total_df,
        dpi=args.dpi,
    )

    total_metrics = create_chart(
        total_df,
        title="Total Functioning Nostr Relays Over Time",
        subtitle_prefix="WebSocket REQ responsive relays",
        source_file=DEFAULT_TOTAL_FILE,
        output_path=out_dir / "total_relay_count_chart.png",
        theme=TOTAL_THEME,
        rolling_window=args.rolling_window,
        x_bounds=x_bounds,
        dpi=args.dpi,
    )

    if not bitchat_metrics or not total_metrics:
        print("Error: failed to generate one or more relay count charts.", file=sys.stderr)
        return 1

    print(
        f"Generated BitChat relay chart: {bitchat_metrics['observations']} daily points "
        f"({bitchat_metrics['first_date'].date()} to {bitchat_metrics['latest_date'].date()}), "
        f"latest={bitchat_metrics['latest_count']}, peak={bitchat_metrics['peak_count']}"
    )
    print(
        f"Generated total relay chart: {total_metrics['observations']} daily points "
        f"({total_metrics['first_date'].date()} to {total_metrics['latest_date'].date()}), "
        f"latest={total_metrics['latest_count']}, peak={total_metrics['peak_count']}"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
