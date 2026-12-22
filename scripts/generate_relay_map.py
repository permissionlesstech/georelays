#!/usr/bin/env python3
"""
Generate World Maps of Nostr Relay Locations

Reads nostr_relays.csv (geolocated BitChat-compatible Nostr relays) and produces
publication-grade visual assets aligned with the repository's trend charts:

1. assets/relay_locations_static.png       - Clustered proportional bubble world map
2. assets/relay_locations_heatmap.png      - Log-scaled Gaussian relay density heatmap
3. assets/relay_locations_interactive.html - Interactive Leaflet map with clustering
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import math
import os
from pathlib import Path
import subprocess
import unicodedata

import matplotlib

matplotlib.use("Agg")

import matplotlib.colors as mcolors
import matplotlib.patches as mpatches
from matplotlib.path import Path as MplPath
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# Visual design tokens matching scripts/track_relay_counts.py
FIG_WIDTH = 12.0
FIG_HEIGHT = 6.85
DEFAULT_DPI = 200
DEFAULT_CLUSTER_RADIUS_KM = 65.0

TEXT_PRIMARY = "#0F172A"
TEXT_SECONDARY = "#475569"
TEXT_MUTED = "#64748B"
BORDER_COLOR = "#E2E8F0"
FRAME_COLOR = "#CBD5E1"

BITCHAT_DEEP = "#0B4F4A"
BITCHAT_PRIMARY = "#0F766E"
BITCHAT_MID = "#0D9488"
BITCHAT_BRIGHT = "#14B8A6"
BITCHAT_LIGHT = "#5EEAD4"
OTHER_SLATE = "#94A3B8"

OCEAN_COLOR = "#EDF4F8"
LAND_COLOR = "#E2E8EE"
COAST_COLOR = "#BFCEDB"
COUNTRY_BORDER_COLOR = "#F8FAFC"
GRATICULE_COLOR = "#D7E4EE"


def escape_popup_text(value) -> str:
    """Safely escape untrusted text for Folium HTML + JS template-literal popups."""
    text = "".join(
        "" if unicodedata.category(ch) in {"Cc", "Cf"} else ch for ch in str(value)
    )
    escaped = html.escape(text, quote=True)
    # Folium wraps popup HTML inside JS backtick template literals ($(`...`)).
    return escaped.replace("`", "&#96;").replace("$", "&#36;")


def _resolve_dataset_date(csv_path: str | Path | None) -> str:
    """Return the UTC YYYY-MM-DD date of the relay dataset."""
    if csv_path is not None:
        path = Path(csv_path)
        if path.exists():
            try:
                status = subprocess.run(
                    ["git", "status", "--porcelain", "--", str(path)],
                    cwd=path.parent,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if status.returncode == 0 and not status.stdout.strip():
                    log = subprocess.run(
                        ["git", "log", "-1", "--format=%cI", "--", str(path)],
                        cwd=path.parent,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    iso = log.stdout.strip()
                    if log.returncode == 0 and iso:
                        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
                        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
            except (OSError, ValueError):
                pass
            try:
                mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
                return mtime.strftime("%Y-%m-%d")
            except OSError:
                pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _clean_relay_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Return a clean copy of relay data with finite, in-bounds coordinates."""
    cleaned = df.copy()
    cleaned["Latitude"] = pd.to_numeric(cleaned["Latitude"], errors="coerce")
    cleaned["Longitude"] = pd.to_numeric(cleaned["Longitude"], errors="coerce")
    cleaned = cleaned.dropna(subset=["Latitude", "Longitude"])
    cleaned = cleaned[
        np.isfinite(cleaned["Latitude"])
        & np.isfinite(cleaned["Longitude"])
        & (cleaned["Latitude"] >= -90.0)
        & (cleaned["Latitude"] <= 90.0)
        & (cleaned["Longitude"] >= -180.0)
        & (cleaned["Longitude"] <= 180.0)
    ]
    return cleaned.reset_index(drop=True)


def _load_country_polygons() -> list[dict]:
    """Load Natural Earth 50m country polygons with prepared geometries."""
    from cartopy.io import shapereader
    from shapely.prepared import prep

    shp = shapereader.natural_earth(
        resolution="50m", category="cultural", name="admin_0_countries"
    )
    reader = shapereader.Reader(shp)
    countries: list[dict] = []
    for rec in reader.records():
        attrs = rec.attributes
        iso = attrs.get("ISO_A2_EH") or attrs.get("ISO_A2") or ""
        if iso in {"", "-99"}:
            iso = attrs.get("POSTAL") or ""
        name = attrs.get("NAME") or attrs.get("ADMIN") or "Unknown"
        countries.append(
            {
                "name": name,
                "iso": iso if iso and iso != "-99" else name[:3].upper(),
                "continent": attrs.get("CONTINENT") or "Other",
                "geom": rec.geometry,
                "prep": prep(rec.geometry),
            }
        )
    return countries


def enrich_relay_geography(
    df: pd.DataFrame, countries: list[dict] | None = None
) -> pd.DataFrame:
    """Annotate each relay row with its country, ISO code, and continent."""
    from shapely.geometry import Point

    if countries is None:
        countries = _load_country_polygons()

    # Deduplicate coordinate lookups for speed (hundreds of relays share coordinates)
    unique_coords = df[["Latitude", "Longitude"]].drop_duplicates()
    lookup: dict[tuple[float, float], tuple[str, str, str]] = {}

    for row in unique_coords.itertuples(index=False):
        pt = Point(float(row.Longitude), float(row.Latitude))
        hit = None
        for country in countries:
            if country["prep"].contains(pt):
                hit = country
                break
        if hit is None:
            best_d = 1.5
            for country in countries:
                dist = country["geom"].distance(pt)
                if dist < best_d:
                    best_d = dist
                    hit = country
        if hit is not None:
            lookup[(row.Latitude, row.Longitude)] = (
                hit["name"],
                hit["iso"],
                hit["continent"],
            )
        else:
            lookup[(row.Latitude, row.Longitude)] = ("Unknown", "—", "Other")

    enriched = df.copy()
    mapped = [
        lookup[(lat, lon)]
        for lat, lon in zip(enriched["Latitude"], enriched["Longitude"])
    ]
    enriched["country"] = [m[0] for m in mapped]
    enriched["iso"] = [m[1] for m in mapped]
    enriched["continent"] = [m[2] for m in mapped]
    return enriched


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two WGS84 coordinates."""
    earth_radius_km = 6371.0
    lat1_r, lon1_r, lat2_r, lon2_r = map(math.radians, (lat1, lon1, lat2, lon2))
    dlat = lat2_r - lat1_r
    dlon = lon2_r - lon1_r
    a = (
        math.sin(dlat / 2.0) ** 2
        + math.cos(lat1_r) * math.cos(lat2_r) * math.sin(dlon / 2.0) ** 2
    )
    return 2.0 * earth_radius_km * math.asin(math.sqrt(min(1.0, a)))


def cluster_relays(
    df: pd.DataFrame, radius_km: float = DEFAULT_CLUSTER_RADIUS_KM
) -> pd.DataFrame:
    """
    Aggregate nearby relay coordinates into metro-scale hubs using greedy
    weighted-centroid clustering ordered by descending point density.
    """
    if df.empty:
        return pd.DataFrame(columns=["lat", "lon", "count"])

    exact = (
        df.groupby(["Latitude", "Longitude"], as_index=False)
        .size()
        .rename(columns={"size": "count"})
        .sort_values("count", ascending=False)
    )
    clusters: list[dict[str, float | int]] = []
    for row in exact.itertuples(index=False):
        placed = False
        for cl in clusters:
            if (
                haversine_km(
                    float(row.Latitude),
                    float(row.Longitude),
                    float(cl["lat"]),
                    float(cl["lon"]),
                )
                <= radius_km
            ):
                total = int(cl["count"]) + int(row.count)
                cl["lat"] = (
                    float(cl["lat"]) * int(cl["count"])
                    + float(row.Latitude) * int(row.count)
                ) / total
                cl["lon"] = (
                    float(cl["lon"]) * int(cl["count"])
                    + float(row.Longitude) * int(row.count)
                ) / total
                cl["count"] = total
                placed = True
                break
        if not placed:
            clusters.append(
                {
                    "lat": float(row.Latitude),
                    "lon": float(row.Longitude),
                    "count": int(row.count),
                }
            )
    return (
        pd.DataFrame(clusters)
        .sort_values("count", ascending=False)
        .reset_index(drop=True)
    )


def _bubble_size(count: np.ndarray | float) -> np.ndarray | float:
    """Perceptual bubble area curve separating single relays from mega-hubs."""
    c = np.asarray(count, dtype=float)
    return 10.0 + 8.0 * np.power(c, 0.80)


def _pick_bubble_color(count: int) -> str:
    if count >= 40:
        return BITCHAT_DEEP
    if count >= 10:
        return BITCHAT_PRIMARY
    if count >= 3:
        return BITCHAT_MID
    return BITCHAT_BRIGHT


def _build_kpi_items(df: pd.DataFrame) -> list[tuple[str, str, str, float]]:
    n_relays = len(df)
    n_locations = len(df.groupby(["Latitude", "Longitude"])) if n_relays else 0
    known = df[df["country"] != "Unknown"] if "country" in df.columns else df.iloc[0:0]
    country_counts = known["country"].value_counts()
    n_countries = int(len(country_counts))

    if n_countries > 0 and n_relays > 0:
        top_country = str(country_counts.index[0])
        top_count = int(country_counts.iloc[0])
        top_iso = str(known.loc[known["country"] == top_country, "iso"].iloc[0])
        top_pct = 100.0 * top_count / n_relays
        top_label = f"{top_iso} · {top_pct:.0f}%"
    else:
        top_label = "—"

    return [
        ("RELAYS", f"{n_relays:,}", BITCHAT_PRIMARY, 14.2),
        ("COUNTRIES", f"{n_countries:,}", TEXT_PRIMARY, 12.2),
        ("LOCATIONS", f"{n_locations:,}", TEXT_PRIMARY, 12.2),
        ("TOP COUNTRY", top_label, TEXT_SECONDARY, 12.2),
    ]


def _setup_card_figure(
    *,
    title: str,
    subtitle: str,
    kpi_items: list[tuple[str, str, str, float]],
    footer_left: str,
    updated_date: str,
) -> plt.Figure:
    """Create the standardized white card figure matching the README trend charts."""
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["DejaVu Sans", "Liberation Sans", "Arial"],
        }
    )
    fig = plt.figure(figsize=(FIG_WIDTH, FIG_HEIGHT), facecolor="#FFFFFF")

    # Subtle outer rounded border so the map reads cleanly on GitHub light & dark themes
    fig.patches.append(
        mpatches.FancyBboxPatch(
            (0.004, 0.007),
            0.992,
            0.986,
            boxstyle="round,pad=0.0,rounding_size=0.012",
            transform=fig.transFigure,
            facecolor="none",
            edgecolor=BORDER_COLOR,
            linewidth=1.1,
            zorder=30,
        )
    )

    # Header title + subtitle
    fig.text(
        0.032,
        0.938,
        title,
        fontsize=15.0,
        fontweight="bold",
        color=TEXT_PRIMARY,
        ha="left",
        va="top",
    )
    fig.text(
        0.032,
        0.884,
        subtitle,
        fontsize=9.1,
        color=TEXT_MUTED,
        ha="left",
        va="top",
    )

    # Right-aligned KPI strip
    kpi_right_edges = [0.650, 0.750, 0.850, 0.968]
    for (label, value, color, val_size), x_right in zip(kpi_items, kpi_right_edges):
        fig.text(
            x_right,
            0.938,
            label,
            fontsize=7.5,
            fontweight="bold",
            color=TEXT_MUTED,
            ha="right",
            va="top",
        )
        fig.text(
            x_right,
            0.870,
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
            [0.838, 0.838],
            transform=fig.transFigure,
            color=BORDER_COLOR,
            linewidth=0.9,
        )
    )

    # Footer
    fig.text(
        0.032,
        0.025,
        footer_left,
        fontsize=7.9,
        color=TEXT_MUTED,
        ha="left",
        va="bottom",
    )
    fig.text(
        0.968,
        0.025,
        f"Updated {updated_date} UTC",
        fontsize=7.9,
        color=TEXT_MUTED,
        ha="right",
        va="bottom",
    )
    return fig


def _make_cropped_robinson_boundary(
    proj, *, lat_min: float = -56.0, lat_max: float = 78.0
) -> tuple[MplPath, np.ndarray]:
    """Build a smooth Robinson projection boundary cropped above Antarctica."""
    import cartopy.crs as ccrs

    lons_top = np.linspace(-180.0, 180.0, 140)
    lats_right = np.linspace(lat_max, lat_min, 140)
    lons_bot = np.linspace(180.0, -180.0, 140)
    lats_left = np.linspace(lat_min, lat_max, 140)

    lons = np.concatenate(
        [
            lons_top,
            np.full_like(lats_right, 180.0),
            lons_bot,
            np.full_like(lats_left, -180.0),
        ]
    )
    lats = np.concatenate(
        [
            np.full_like(lons_top, lat_max),
            lats_right,
            np.full_like(lons_bot, lat_min),
            lats_left,
        ]
    )

    pts = proj.transform_points(ccrs.PlateCarree(), lons, lats)
    xy = pts[:, :2]
    return MplPath(xy), xy


def _add_robinson_basemap(fig: plt.Figure, df: pd.DataFrame):
    """Draw the crisp 50m Natural Earth Robinson world basemap."""
    import cartopy.crs as ccrs
    import cartopy.feature as cfeature

    proj = ccrs.Robinson()
    ax = fig.add_axes([0.018, 0.118, 0.964, 0.702], projection=proj)
    ax.set_facecolor(OCEAN_COLOR)

    min_data_lat = float(df["Latitude"].min()) if not df.empty else -56.0
    lat_min = max(-85.0, min(-56.0, min_data_lat - 4.0))
    lat_max = 78.0
    bound_path, bound_xy = _make_cropped_robinson_boundary(
        proj, lat_min=lat_min, lat_max=lat_max
    )
    ax.set_boundary(bound_path, transform=proj)

    pad_x = (bound_xy[:, 0].max() - bound_xy[:, 0].min()) * 0.004
    pad_y = (bound_xy[:, 1].max() - bound_xy[:, 1].min()) * 0.010
    ax.set_xlim(bound_xy[:, 0].min() - pad_x, bound_xy[:, 0].max() + pad_x)
    ax.set_ylim(bound_xy[:, 1].min() - pad_y, bound_xy[:, 1].max() + pad_y)
    ax.spines["geo"].set_edgecolor(FRAME_COLOR)
    ax.spines["geo"].set_linewidth(0.85)

    ax.gridlines(
        crs=ccrs.PlateCarree(),
        draw_labels=False,
        xlocs=range(-120, 180, 60),
        ylocs=[-30, 0, 30, 60],
        linewidth=0.45,
        color=GRATICULE_COLOR,
        linestyle="-",
        alpha=0.80,
        zorder=1,
    )

    land = cfeature.NaturalEarthFeature("physical", "land", "50m")
    ax.add_feature(land, facecolor=LAND_COLOR, edgecolor="none", zorder=2)

    lakes = cfeature.NaturalEarthFeature("physical", "lakes", "50m")
    ax.add_feature(
        lakes, facecolor=OCEAN_COLOR, edgecolor=COAST_COLOR, linewidth=0.35, zorder=2.5
    )

    borders = cfeature.NaturalEarthFeature(
        "cultural", "admin_0_boundary_lines_land", "50m"
    )
    ax.add_feature(
        borders,
        facecolor="none",
        edgecolor=COUNTRY_BORDER_COLOR,
        linewidth=0.52,
        zorder=3,
    )

    coast = cfeature.NaturalEarthFeature("physical", "coastline", "50m")
    ax.add_feature(
        coast, facecolor="none", edgecolor=COAST_COLOR, linewidth=0.45, zorder=3.5
    )
    return ax, proj


def _plot_clustered_bubbles(
    ax,
    proj,
    clusters: pd.DataFrame,
    *,
    scale_mult: float = 1.0,
    show_top_callout: bool = True,
) -> None:
    """Plot layered luminous proportional bubbles for clustered relay hubs."""
    import cartopy.crs as ccrs

    if clusters.empty:
        return

    lons = clusters["lon"].to_numpy(dtype=float)
    lats = clusters["lat"].to_numpy(dtype=float)
    cnts = clusters["count"].to_numpy(dtype=int)
    sizes = _bubble_size(cnts) * scale_mult

    # Ambient outer halo
    ax.scatter(
        lons,
        lats,
        s=sizes * 2.75,
        facecolor=BITCHAT_BRIGHT,
        edgecolor="none",
        alpha=0.14,
        transform=ccrs.PlateCarree(),
        zorder=5,
    )

    # Mid pulse ring for multi-relay clusters
    mid_mask = cnts >= 3
    if np.any(mid_mask):
        ax.scatter(
            lons[mid_mask],
            lats[mid_mask],
            s=sizes[mid_mask] * 1.55,
            facecolor=BITCHAT_MID,
            edgecolor="none",
            alpha=0.22,
            transform=ccrs.PlateCarree(),
            zorder=5.5,
        )

    # Core proportional bubbles (largest plotted first so smaller neighbors stay readable)
    colors = [_pick_bubble_color(int(n)) for n in cnts]
    ax.scatter(
        lons,
        lats,
        s=sizes,
        c=colors,
        alpha=0.93,
        edgecolor="#FFFFFF",
        linewidth=0.80,
        transform=ccrs.PlateCarree(),
        zorder=6,
    )

    # Clean callout for the dominant hub when it accounts for a significant share
    if show_top_callout:
        top = clusters.iloc[0]
        total = int(cnts.sum())
        top_count = int(top["count"])
        if total > 0 and top_count >= 25 and (top_count / total) >= 0.15:
            top_lon = float(top["lon"])
            top_lat = float(top["lat"])
            x_proj, y_proj = proj.transform_point(
                top_lon, top_lat, ccrs.PlateCarree()
            )
            if -90.0 <= top_lon <= -55.0 and 20.0 <= top_lat <= 55.0:
                xytext, ha = (26, -24), "left"
            elif top_lon > 100.0:
                xytext, ha = (-24, -22), "right"
            elif -15.0 <= top_lon <= 35.0 and top_lat >= 35.0:
                xytext, ha = (-26, -22), "right"
            else:
                xytext, ha = (24, 18), "left"

            ax.annotate(
                f"Top hub · {top_count:,} relays ({100.0 * top_count / total:.0f}%)",
                xy=(x_proj, y_proj),
                xycoords="data",
                xytext=xytext,
                textcoords="offset points",
                fontsize=7.6,
                fontweight="bold",
                color=TEXT_PRIMARY,
                ha=ha,
                va="center",
                bbox=dict(
                    boxstyle="round,pad=0.36,rounding_size=0.25",
                    facecolor="#FFFFFF",
                    edgecolor=FRAME_COLOR,
                    linewidth=0.8,
                    alpha=0.95,
                ),
                arrowprops=dict(
                    arrowstyle="-",
                    color=TEXT_MUTED,
                    linewidth=0.85,
                    shrinkA=2,
                    shrinkB=12,
                ),
                zorder=9,
            )


def _draw_bubble_legend(fig: plt.Figure, *, x0: float = 0.098, y0: float = 0.144) -> None:
    """Draw the floating proportional bubble legend in the South Pacific ocean."""
    leg_ax = fig.add_axes([x0, y0, 0.212, 0.145], zorder=12)
    leg_ax.set_facecolor("none")
    leg_ax.axis("off")
    leg_ax.set_xlim(0, 1)
    leg_ax.set_ylim(0, 1)

    leg_ax.add_patch(
        mpatches.FancyBboxPatch(
            (0.02, 0.04),
            0.96,
            0.92,
            boxstyle="round,pad=0.02,rounding_size=0.08",
            facecolor="#FFFFFF",
            edgecolor=BORDER_COLOR,
            linewidth=0.85,
            alpha=0.94,
            zorder=1,
        )
    )
    leg_ax.text(
        0.09,
        0.82,
        "RELAYS PER CLUSTER",
        fontsize=6.8,
        fontweight="bold",
        color=TEXT_MUTED,
        ha="left",
        va="center",
        zorder=2,
    )

    sample_counts = [1, 5, 20, 100]
    xs = [0.16, 0.35, 0.57, 0.82]
    for x_pos, sc in zip(xs, sample_counts):
        s_val = float(_bubble_size(sc))
        leg_ax.scatter(
            [x_pos],
            [0.48],
            s=s_val * 1.9,
            facecolor=BITCHAT_BRIGHT,
            edgecolor="none",
            alpha=0.14,
            zorder=2.5,
        )
        leg_ax.scatter(
            [x_pos],
            [0.48],
            s=s_val,
            c=[_pick_bubble_color(sc)],
            alpha=0.93,
            edgecolor="#FFFFFF",
            linewidth=0.8,
            zorder=3,
        )
        leg_ax.text(
            x_pos,
            0.16,
            f"{sc}+" if sc == 100 else str(sc),
            fontsize=7.3,
            color=TEXT_SECONDARY,
            ha="center",
            va="center",
            zorder=3,
        )


def _draw_europe_inset(
    fig: plt.Figure, main_ax, clusters: pd.DataFrame, *, bottom_y: float = 0.144
) -> None:
    """Draw a zoomed Europe detail inset in the open Indian Ocean when dense."""
    import cartopy.crs as ccrs
    import cartopy.feature as cfeature

    eu_lon_min, eu_lon_max = -10.5, 31.5
    eu_lat_min, eu_lat_max = 39.2, 62.5
    eu_clusters = clusters[
        (clusters["lon"] >= eu_lon_min - 1.0)
        & (clusters["lon"] <= eu_lon_max + 1.0)
        & (clusters["lat"] >= eu_lat_min - 1.0)
        & (clusters["lat"] <= eu_lat_max + 1.0)
    ]
    if len(eu_clusters) < 5:
        return

    # Subtle dashed zoom extent box on the main world map
    box_lons = np.concatenate(
        [
            np.linspace(eu_lon_min, eu_lon_max, 25),
            np.full(15, eu_lon_max),
            np.linspace(eu_lon_max, eu_lon_min, 25),
            np.full(15, eu_lon_min),
        ]
    )
    box_lats = np.concatenate(
        [
            np.full(25, eu_lat_max),
            np.linspace(eu_lat_max, eu_lat_min, 15),
            np.full(25, eu_lat_min),
            np.linspace(eu_lat_min, eu_lat_max, 15),
        ]
    )
    main_ax.plot(
        box_lons,
        box_lats,
        color=TEXT_MUTED,
        linewidth=0.70,
        linestyle="--",
        alpha=0.65,
        transform=ccrs.PlateCarree(),
        zorder=4.5,
    )

    pad_x = 0.0055
    pad_y = pad_x * (FIG_WIDTH / FIG_HEIGHT)
    in_rect = [0.602, bottom_y + pad_y, 0.194, 0.236]

    eu_proj = ccrs.LambertConformal(central_longitude=10.5, central_latitude=51.0)
    in_ax = fig.add_axes(in_rect, projection=eu_proj, zorder=11)
    in_ax.set_extent(
        [eu_lon_min, eu_lon_max, eu_lat_min, eu_lat_max], crs=ccrs.PlateCarree()
    )
    in_ax.set_facecolor(OCEAN_COLOR)

    land = cfeature.NaturalEarthFeature("physical", "land", "50m")
    in_ax.add_feature(land, facecolor=LAND_COLOR, edgecolor="none", zorder=2)
    lakes = cfeature.NaturalEarthFeature("physical", "lakes", "50m")
    in_ax.add_feature(
        lakes, facecolor=OCEAN_COLOR, edgecolor=COAST_COLOR, linewidth=0.35, zorder=2.5
    )
    borders = cfeature.NaturalEarthFeature(
        "cultural", "admin_0_boundary_lines_land", "50m"
    )
    in_ax.add_feature(
        borders,
        facecolor="none",
        edgecolor=COUNTRY_BORDER_COLOR,
        linewidth=0.55,
        zorder=3,
    )
    coast = cfeature.NaturalEarthFeature("physical", "coastline", "50m")
    in_ax.add_feature(
        coast, facecolor="none", edgecolor=COAST_COLOR, linewidth=0.45, zorder=3.5
    )

    in_ax.spines["geo"].set_edgecolor(BORDER_COLOR)
    in_ax.spines["geo"].set_linewidth(0.7)

    _plot_clustered_bubbles(
        in_ax, eu_proj, eu_clusters, scale_mult=0.80, show_top_callout=False
    )

    in_ax.text(
        0.045,
        0.935,
        "EUROPE DETAIL",
        transform=in_ax.transAxes,
        fontsize=6.4,
        fontweight="bold",
        color=TEXT_SECONDARY,
        ha="left",
        va="top",
        bbox=dict(
            boxstyle="round,pad=0.22,rounding_size=0.2",
            facecolor="#FFFFFF",
            edgecolor=BORDER_COLOR,
            alpha=0.93,
            linewidth=0.6,
        ),
        zorder=12,
    )

    # Apply aspect and wrap a pixel-symmetric white rounded card around the actual axes box
    in_ax.apply_aspect()
    pos = in_ax.get_position()
    fig.patches.append(
        mpatches.FancyBboxPatch(
            (pos.x0 - pad_x, pos.y0 - pad_y),
            pos.width + 2.0 * pad_x,
            pos.height + 2.0 * pad_y,
            boxstyle="round,pad=0.0,rounding_size=0.010",
            transform=fig.transFigure,
            facecolor="#FFFFFF",
            edgecolor=FRAME_COLOR,
            linewidth=0.9,
            alpha=0.97,
            zorder=10,
        )
    )


def _draw_regional_distribution_bar(fig: plt.Figure, df: pd.DataFrame) -> None:
    """Draw the flush-aligned regional breakdown bar and inline legend strip."""
    n_relays = len(df)
    if n_relays == 0 or "continent" not in df.columns:
        return

    cont_counts = df["continent"].value_counts()
    na = int(cont_counts.get("North America", 0))
    eu = int(cont_counts.get("Europe", 0))
    asia = int(cont_counts.get("Asia", 0))
    other = max(0, n_relays - na - eu - asia)

    regions = [
        ("North America", na, BITCHAT_PRIMARY),
        ("Europe", eu, BITCHAT_BRIGHT),
        ("Asia", asia, BITCHAT_LIGHT),
        ("Other", other, OTHER_SLATE),
    ]
    regions = [(name, cnt, col) for name, cnt, col in regions if cnt > 0]
    if not regions:
        return

    # Label widths only need the Agg renderer. A full canvas draw repaints the
    # Robinson basemap and costs several seconds on each map.
    renderer = fig.canvas.get_renderer()
    fig_w_px = fig.get_figwidth() * fig.dpi

    bar_y0 = 0.074
    bar_h_fig = 0.0155
    y_mid = bar_y0 + bar_h_fig * 0.50

    dot_d_fig = 0.0072
    dot_gap_fig = 0.0065
    item_gap_fig = 0.020

    items_info: list[tuple[str, str, float]] = []
    for name, cnt, col in regions:
        pct = 100.0 * cnt / n_relays
        label_str = f"{name}  {pct:.1f}% ({cnt:,})"
        tmp = fig.text(0, 0, label_str, fontsize=8.1, color=TEXT_SECONDARY)
        w_fig = tmp.get_window_extent(renderer=renderer).width / fig_w_px
        tmp.remove()
        items_info.append((label_str, col, w_fig))

    total_labels_w = sum(
        dot_d_fig + dot_gap_fig + w for _, _, w in items_info
    ) + item_gap_fig * max(len(items_info) - 1, 0)
    labels_start_x = 0.968 - total_labels_w

    cur_x = labels_start_x
    for label_str, col, w_fig in items_info:
        fig.patches.append(
            mpatches.Ellipse(
                (cur_x + dot_d_fig * 0.5, y_mid),
                width=dot_d_fig,
                height=dot_d_fig * (FIG_WIDTH / FIG_HEIGHT),
                transform=fig.transFigure,
                facecolor=col,
                edgecolor="none",
                zorder=5,
            )
        )
        fig.text(
            cur_x + dot_d_fig + dot_gap_fig,
            y_mid,
            label_str,
            fontsize=8.1,
            color=TEXT_SECONDARY,
            ha="left",
            va="center",
        )
        cur_x += dot_d_fig + dot_gap_fig + w_fig + item_gap_fig

    # Flush-left segmented bar with physically circular rounded end-caps
    bar_x0 = 0.032
    bar_w_fig = max(0.18, labels_start_x - 0.024 - bar_x0)
    bar_ax = fig.add_axes([bar_x0, bar_y0, bar_w_fig, bar_h_fig])
    bar_ax.set_facecolor("none")
    bar_ax.axis("off")

    w_in = bar_w_fig * FIG_WIDTH
    h_in = bar_h_fig * FIG_HEIGHT
    bar_ax.set_xlim(0, w_in)
    bar_ax.set_ylim(0, h_in)

    clip_patch = mpatches.FancyBboxPatch(
        (0, 0),
        w_in,
        h_in,
        boxstyle=f"round,pad=0,rounding_size={h_in * 0.48}",
        facecolor="none",
        edgecolor="none",
    )
    bar_ax.add_patch(clip_patch)

    gap = 0.022
    usable_w = max(0.05, w_in - gap * max(len(regions) - 1, 0))
    min_seg = min(0.065, usable_w / max(len(regions), 1))

    raw_ws = [usable_w * (cnt / n_relays) for _, cnt, _ in regions]
    adj_ws = [max(w, min_seg) for w in raw_ws]
    excess = sum(adj_ws) - usable_w
    if excess > 0:
        reducible = [max(0.0, w - min_seg) for w in adj_ws]
        tot_red = sum(reducible)
        if tot_red > 0:
            adj_ws = [w - excess * (r / tot_red) for w, r in zip(adj_ws, reducible)]

    seg_x = 0.0
    for (_, _, col), seg_w in zip(regions, adj_ws):
        rect = mpatches.Rectangle(
            (seg_x, 0), seg_w, h_in, facecolor=col, edgecolor="none", zorder=2
        )
        rect.set_clip_path(clip_patch)
        bar_ax.add_patch(rect)
        seg_x += seg_w + gap


def create_interactive_map(df: pd.DataFrame, output_path: str | Path) -> int:
    """
    Create an interactive HTML map showing relay locations with clustering.

    Args:
        df: DataFrame containing relay data with Latitude and Longitude columns
        output_path: Path to save the HTML map
    """
    import folium
    from folium.plugins import MarkerCluster

    cleaned = _clean_relay_dataframe(df)
    world_map = folium.Map(
        location=[26.0, 8.0],
        zoom_start=2,
        min_zoom=2,
        max_bounds=True,
        tiles=None,
    )
    folium.TileLayer("CartoDB positron", name="Light map", show=True).add_to(world_map)
    folium.TileLayer("CartoDB dark_matter", name="Dark map", show=False).add_to(
        world_map
    )

    marker_cluster = MarkerCluster(name="Relays").add_to(world_map)

    for _, row in cleaned.iterrows():
        url_safe = escape_popup_text(row["Relay URL"])
        lat = float(row["Latitude"])
        lon = float(row["Longitude"])
        popup_html = (
            f'<div style="font-family:system-ui,-apple-system,sans-serif;font-size:13px;">'
            f'<strong style="color:#0F766E;">{url_safe}</strong><br>'
            f'<span style="color:#64748B;font-size:11px;">{lat:.4f}, {lon:.4f}</span>'
            f"</div>"
        )
        folium.Marker(
            location=[lat, lon],
            popup=folium.Popup(popup_html, max_width=320),
            icon=folium.Icon(color="cadetblue", icon="signal", prefix="fa"),
        ).add_to(marker_cluster)

    folium.LayerControl(collapsed=True).add_to(world_map)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    world_map.save(str(output))
    return len(cleaned)


def create_static_map(
    df: pd.DataFrame,
    output_path: str | Path,
    *,
    countries: list[dict] | None = None,
    updated_date: str | None = None,
    dpi: int = DEFAULT_DPI,
    cluster_radius_km: float = DEFAULT_CLUSTER_RADIUS_KM,
) -> int:
    """
    Create a publication-grade static PNG world map showing clustered relay hubs.

    Args:
        df: DataFrame containing relay data with Latitude and Longitude columns
        output_path: Path to save the PNG map
    """
    cleaned = _clean_relay_dataframe(df)
    enriched = (
        cleaned
        if {"country", "iso", "continent"}.issubset(cleaned.columns)
        else enrich_relay_geography(cleaned, countries=countries)
    )
    clusters = cluster_relays(enriched, radius_km=cluster_radius_km)

    date_str = updated_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fig = _setup_card_figure(
        title="Global Distribution of BitChat-Compatible Relays",
        subtitle=(
            f"IPv4-geolocated kind 20000 relays · Clustered within "
            f"{int(round(cluster_radius_km))} km metro hubs · Scaled by cluster size"
        ),
        kpi_items=_build_kpi_items(enriched),
        footer_left="Source: nostr_relays.csv · IPv4 geolocation via DB-IP city database",
        updated_date=date_str,
    )

    ax, proj = _add_robinson_basemap(fig, enriched)
    _plot_clustered_bubbles(ax, proj, clusters, show_top_callout=True)
    _draw_bubble_legend(fig, x0=0.098, y0=0.144)
    _draw_europe_inset(fig, ax, clusters, bottom_y=0.144)
    _draw_regional_distribution_bar(fig, enriched)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(
        output,
        dpi=dpi,
        facecolor=fig.get_facecolor(),
        pil_kwargs={"optimize": True},
    )
    plt.close(fig)
    return len(enriched)


def create_heatmap(
    df: pd.DataFrame,
    output_path: str | Path,
    *,
    countries: list[dict] | None = None,
    updated_date: str | None = None,
    dpi: int = DEFAULT_DPI,
) -> int:
    """
    Create a log-scaled Gaussian density heatmap showing relay concentrations.

    Args:
        df: DataFrame containing relay data with Latitude and Longitude columns
        output_path: Path to save the PNG heatmap
    """
    import cartopy.crs as ccrs
    from scipy.ndimage import gaussian_filter

    cleaned = _clean_relay_dataframe(df)
    enriched = (
        cleaned
        if {"country", "iso", "continent"}.issubset(cleaned.columns)
        else enrich_relay_geography(cleaned, countries=countries)
    )

    date_str = updated_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fig = _setup_card_figure(
        title="Global Density Heatmap of BitChat-Compatible Relays",
        subtitle=(
            "Log-scaled Gaussian spatial density · Highlighting both major "
            "hosting corridors and regional nodes"
        ),
        kpi_items=_build_kpi_items(enriched),
        footer_left=(
            "Source: nostr_relays.csv · IPv4 geolocation via DB-IP city database "
            "· Log-normalized kernel density"
        ),
        updated_date=date_str,
    )

    ax, _ = _add_robinson_basemap(fig, enriched)

    cmap = mcolors.LinearSegmentedColormap.from_list(
        "georelays_heat",
        [
            (0.00, (0.08, 0.72, 0.65, 0.00)),
            (0.14, (0.37, 0.92, 0.83, 0.40)),
            (0.36, (0.08, 0.72, 0.65, 0.68)),
            (0.60, (0.06, 0.46, 0.43, 0.82)),
            (0.82, (0.07, 0.30, 0.36, 0.90)),
            (1.00, (0.85, 0.47, 0.02, 0.96)),
        ],
    )

    if not enriched.empty:
        # 0.25-degree grid yields silky-smooth kernel contours without visible blocks
        nx, ny = 1440, 720
        lon_edges = np.linspace(-180.0, 180.0, nx + 1)
        lat_edges = np.linspace(-90.0, 90.0, ny + 1)
        hist, _, _ = np.histogram2d(
            enriched["Latitude"].to_numpy(dtype=float),
            enriched["Longitude"].to_numpy(dtype=float),
            bins=[lat_edges, lon_edges],
        )
        dense_core = gaussian_filter(hist, sigma=(6.0, 7.6))
        wide_halo = gaussian_filter(hist, sigma=(15.0, 19.0))
        density = dense_core * 0.72 + wide_halo * 0.28

        log_d = np.log1p(density * 72.0)
        vmax = float(log_d.max())
        if vmax > 0.0:
            norm_d = log_d / vmax
            norm_d = np.where(norm_d < 0.04, np.nan, norm_d)
            lon_centers = 0.5 * (lon_edges[:-1] + lon_edges[1:])
            lat_centers = 0.5 * (lat_edges[:-1] + lat_edges[1:])
            ax.pcolormesh(
                lon_centers,
                lat_centers,
                norm_d,
                cmap=cmap,
                vmin=0.0,
                vmax=1.0,
                shading="auto",
                transform=ccrs.PlateCarree(),
                zorder=5,
            )

        exact = enriched.groupby(["Latitude", "Longitude"], as_index=False).size()
        ax.scatter(
            exact["Longitude"],
            exact["Latitude"],
            s=5.5,
            facecolor="#FFFFFF",
            edgecolor=BITCHAT_PRIMARY,
            linewidth=0.45,
            alpha=0.78,
            transform=ccrs.PlateCarree(),
            zorder=6,
        )

    # Floating compact log-density colorbar legend in South Pacific ocean
    c_ax = fig.add_axes([0.098, 0.144, 0.205, 0.102], zorder=12)
    c_ax.set_facecolor("none")
    c_ax.axis("off")
    c_ax.set_xlim(0, 1)
    c_ax.set_ylim(0, 1)
    c_ax.add_patch(
        mpatches.FancyBboxPatch(
            (0.0, 0.0),
            1.0,
            1.0,
            boxstyle="round,pad=0.02,rounding_size=0.10",
            facecolor="#FFFFFF",
            edgecolor=BORDER_COLOR,
            linewidth=0.85,
            alpha=0.94,
            zorder=1,
        )
    )
    c_ax.text(
        0.08,
        0.77,
        "RELATIVE RELAY DENSITY (LOG)",
        fontsize=6.4,
        fontweight="bold",
        color=TEXT_MUTED,
        ha="left",
        va="center",
        zorder=2,
    )
    c_ax.add_patch(
        mpatches.Rectangle(
            (0.08, 0.35),
            0.84,
            0.23,
            facecolor=OCEAN_COLOR,
            edgecolor=BORDER_COLOR,
            linewidth=0.5,
            zorder=2.5,
        )
    )
    grad = np.linspace(0.04, 1.0, 256).reshape(1, -1)
    c_ax.imshow(
        grad,
        cmap=cmap,
        vmin=0.0,
        vmax=1.0,
        aspect="auto",
        extent=[0.08, 0.92, 0.35, 0.58],
        zorder=3,
    )
    c_ax.text(
        0.08,
        0.16,
        "Low",
        fontsize=7.0,
        color=TEXT_SECONDARY,
        ha="left",
        va="center",
        zorder=3,
    )
    c_ax.text(
        0.92,
        0.16,
        "Peak",
        fontsize=7.0,
        color=TEXT_SECONDARY,
        ha="right",
        va="center",
        zorder=3,
    )

    _draw_regional_distribution_bar(fig, enriched)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(
        output,
        dpi=dpi,
        facecolor=fig.get_facecolor(),
        pil_kwargs={"optimize": True},
    )
    plt.close(fig)
    return len(enriched)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate static, heatmap, and interactive world maps of Nostr relays."
    )
    parser.add_argument(
        "--input",
        default="nostr_relays.csv",
        help="Input CSV file with Relay URL, Latitude, Longitude (default: nostr_relays.csv).",
    )
    parser.add_argument(
        "--output-dir",
        default="assets",
        help="Directory to write generated map assets (default: assets).",
    )
    parser.add_argument(
        "--dpi",
        type=int,
        default=DEFAULT_DPI,
        help=f"Output PNG DPI (default: {DEFAULT_DPI}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Generate static, heatmap, and interactive maps of relay locations."""
    args = parse_args(argv)

    script_dir = Path(__file__).resolve().parent
    root_dir = script_dir.parent
    os.chdir(root_dir)

    input_path = Path(args.input)
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    df = _clean_relay_dataframe(pd.read_csv(input_path))
    updated_date = _resolve_dataset_date(input_path)

    # Load Natural Earth country polygons once and share across static & heatmap renders
    countries = _load_country_polygons()
    enriched = enrich_relay_geography(df, countries=countries)

    # Generate maps. Any failure must propagate so CI cannot commit a partial
    # update while reporting a successful workflow.
    relay_count_interactive = create_interactive_map(
        enriched,
        out_dir / "relay_locations_interactive.html",
    )
    relay_count_static = create_static_map(
        enriched,
        out_dir / "relay_locations_static.png",
        countries=countries,
        updated_date=updated_date,
        dpi=args.dpi,
    )
    relay_count_heatmap = create_heatmap(
        enriched,
        out_dir / "relay_locations_heatmap.png",
        countries=countries,
        updated_date=updated_date,
        dpi=args.dpi,
    )

    print(f"Generated interactive map with {relay_count_interactive} relays")
    print(f"Generated static map with {relay_count_static} relays")
    print(f"Generated heatmap with {relay_count_heatmap} relays")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
