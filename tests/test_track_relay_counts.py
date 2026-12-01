import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import track_relay_counts as trc  # noqa: E402


def _git(cwd: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    cmd_env = os.environ.copy()
    if env:
        cmd_env.update(env)
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=cmd_env,
        capture_output=True,
        text=True,
        check=True,
    )


def _commit_snapshot(
    repo: Path,
    dt: datetime,
    bitchat_count: int,
    total_count: int,
    message: str = "Automated update",
) -> None:
    csv_lines = ["Relay URL,Latitude,Longitude"] + [
        f"relay{i}.example.com,40.0,-74.0" for i in range(bitchat_count)
    ]
    (repo / "nostr_relays.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

    payload = {
        "functioning_relays": [f"wss://relay{i}.example.com" for i in range(total_count)]
    }
    (repo / "relay_discovery_results.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )

    _git(repo, "add", "nostr_relays.csv", "relay_discovery_results.json")
    iso = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    _git(
        repo,
        "commit",
        "-m",
        message,
        env={
            "GIT_AUTHOR_DATE": iso,
            "GIT_COMMITTER_DATE": iso,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )


class ParserTests(unittest.TestCase):
    def test_parse_bitchat_csv_count(self):
        csv_bytes = b"Relay URL,Latitude,Longitude\na.com,1,2\nb.com,3,4\n\n"
        self.assertEqual(trc.parse_bitchat_csv_count(csv_bytes), 2)
        self.assertEqual(trc.parse_bitchat_csv_count(b"Relay URL,Latitude,Longitude\n"), 0)
        self.assertEqual(trc.parse_bitchat_csv_count(b""), 0)

    def test_parse_total_json_count(self):
        valid = json.dumps({"functioning_relays": ["wss://a", "wss://b", "wss://c"]}).encode()
        self.assertEqual(trc.parse_total_json_count(valid), 3)
        self.assertEqual(trc.parse_total_json_count(b"{}"), 0)
        self.assertEqual(trc.parse_total_json_count(b"not-json"), 0)
        self.assertEqual(trc.parse_total_json_count(b'{"functioning_relays": "bad"}'), 0)


class SeriesAndMetricsTests(unittest.TestCase):
    def test_build_daily_series_deduplicates_same_utc_day_and_filters_days(self):
        blobs = {
            "a" * 40: b"Relay URL,Latitude,Longitude\n" + b"r.com,1,2\n" * 10,
            "b" * 40: b"Relay URL,Latitude,Longitude\n" + b"r.com,1,2\n" * 25,
            "c" * 40: b"Relay URL,Latitude,Longitude\n" + b"r.com,1,2\n" * 40,
            "d" * 40: b"Relay URL,Latitude,Longitude\n",  # empty -> ignored
        }
        entries = [
            trc.CommitBlob("111", datetime(2025, 8, 24, 16, 0, tzinfo=timezone.utc), "a" * 40),
            trc.CommitBlob("222", datetime(2025, 8, 24, 22, 0, tzinfo=timezone.utc), "b" * 40),
            trc.CommitBlob("333", datetime(2026, 12, 1, 7, 0, tzinfo=timezone.utc), "c" * 40),
            trc.CommitBlob("444", datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc), "d" * 40),
        ]

        full = trc.build_daily_series(entries, blobs, trc.parse_bitchat_csv_count)
        self.assertEqual(len(full), 2)
        self.assertEqual(list(full["count"]), [25, 40])
        self.assertEqual(full["date"].iloc[0], pd.Timestamp("2025-08-24"))
        self.assertEqual(full["date"].iloc[1], pd.Timestamp("2026-12-01"))

        windowed = trc.build_daily_series(entries, blobs, trc.parse_bitchat_csv_count, days=365)
        self.assertEqual(len(windowed), 1)
        self.assertEqual(int(windowed["count"].iloc[0]), 40)

    def test_prepare_plotting_series_breaks_extended_gaps_only(self):
        daily = pd.DataFrame(
            {
                "date": pd.to_datetime(
                    ["2026-01-01", "2026-01-02", "2026-01-04", "2026-01-20", "2026-01-21"]
                ),
                "count": [100, 102, 106, 140, 142],
            }
        )
        cal, gaps = trc.prepare_plotting_series(daily, rolling_window=3, gap_break_days=3)

        # 2026-01-02 -> 2026-01-04 is only 1 missing day: bridged, not in gaps
        # 2026-01-04 -> 2026-01-20 is 15 missing days: broken and recorded in gaps
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0], (pd.Timestamp("2026-01-04"), pd.Timestamp("2026-01-20"), 15))

        cal_by_date = cal.set_index("date")
        self.assertFalse(pd.isna(cal_by_date.loc[pd.Timestamp("2026-01-03"), "plot_count"]))
        self.assertTrue(pd.isna(cal_by_date.loc[pd.Timestamp("2026-01-10"), "plot_count"]))
        self.assertTrue(pd.isna(cal_by_date.loc[pd.Timestamp("2026-01-10"), "rolling_avg"]))

    def test_compute_summary_metrics_yoy_and_short_period(self):
        dates = pd.date_range("2025-08-24", "2026-12-01", freq="D")
        bc = pd.DataFrame({"date": dates, "count": [250 + i // 4 for i in range(len(dates))]})
        tot = pd.DataFrame({"date": dates, "count": [600 + i for i in range(len(dates))]})

        metrics = trc.compute_summary_metrics(bc, peer_total_df=tot)
        self.assertEqual(metrics["change_label"], "1-YEAR CHANGE")
        self.assertGreater(metrics["span_days"], 365)
        self.assertIsNotNone(metrics["share_pct"])

        short_df = bc.tail(30).reset_index(drop=True)
        short_metrics = trc.compute_summary_metrics(short_df)
        self.assertEqual(short_metrics["change_label"], "PERIOD CHANGE")

    def test_compute_nice_y_axis_rounds_cleanly(self):
        y_min, y_max, ticks = trc.compute_nice_y_axis(252, 451)
        self.assertEqual(y_min, 0.0)
        self.assertEqual(y_max, 500.0)
        self.assertEqual(ticks, [0.0, 100.0, 200.0, 300.0, 400.0, 500.0])

        y_min2, y_max2, ticks2 = trc.compute_nice_y_axis(609, 1134)
        self.assertEqual(y_min2, 0.0)
        self.assertEqual(y_max2, 1250.0)
        self.assertEqual(ticks2, [0.0, 250.0, 500.0, 750.0, 1000.0, 1250.0])


class GitPartialCloneAndRenderTests(unittest.TestCase):
    def test_partial_clone_prefetch_extraction_rendering_and_push(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            origin_bare = tmp_path / "origin.git"
            seed_repo = tmp_path / "seed"
            partial_repo = tmp_path / "partial"

            _git(tmp_path, "init", "--bare", str(origin_bare))
            # Enable uploadpack.allowFilter so local file:// partial clone behaves like GitHub
            _git(origin_bare, "config", "uploadpack.allowFilter", "true")
            _git(origin_bare, "config", "uploadpack.allowAnySHA1InWant", "true")

            _git(tmp_path, "clone", str(origin_bare), str(seed_repo))
            _git(seed_repo, "checkout", "-b", "main")

            # Create >1 year of commits including same-day duplicate & a 20-day gap
            start = datetime(2025, 8, 1, 7, 0, tzinfo=timezone.utc)
            schedule = [
                (0, 200, 500),
                (0, 260, 620),  # same-day update -> should settle on 260 / 620
                (90, 280, 660),
                (180, 300, 700),
                (270, 320, 780),
                (300, 440, 980),
                (320, 430, 1020),  # 20-day gap
                (400, 380, 1080),
                (460, 340, 1125),
            ]
            for idx, (day_offset, bc_n, tot_n) in enumerate(schedule):
                hour_offset = 6 if idx == 1 else 0
                _commit_snapshot(
                    seed_repo,
                    start + timedelta(days=day_offset, hours=hour_offset),
                    bc_n,
                    tot_n,
                )

            _git(seed_repo, "push", "-u", "origin", "main")
            _git(origin_bare, "symbolic-ref", "HEAD", "refs/heads/main")

            # Perform a blobless partial clone identical to GitHub Actions (fetch-depth: 0, filter: blob:none)
            _git(
                tmp_path,
                "clone",
                "--filter=blob:none",
                f"file://{origin_bare}",
                str(partial_repo),
            )
            self.assertEqual(trc.get_promisor_remote(cwd=partial_repo), "origin")
            self.assertFalse(trc.is_shallow_repository(cwd=partial_repo))

            bc_entries = trc.list_file_commit_blobs("nostr_relays.csv", cwd=partial_repo)
            tot_entries = trc.list_file_commit_blobs(
                "relay_discovery_results.json", cwd=partial_repo
            )
            self.assertEqual(len(bc_entries), len(schedule))
            self.assertEqual(len(tot_entries), len(schedule))

            all_oids = [e.blob_oid for e in bc_entries] + [e.blob_oid for e in tot_entries]
            prefetched = trc.prefetch_missing_blobs(all_oids, cwd=partial_repo)
            # All historical blobs except HEAD should be prefetched in one batch
            self.assertGreater(prefetched, 0)
            # Second prefetch call should find nothing missing
            self.assertEqual(trc.prefetch_missing_blobs(all_oids, cwd=partial_repo), 0)

            blobs = trc.read_blobs_batch(all_oids, cwd=partial_repo)
            bc_df = trc.build_daily_series(bc_entries, blobs, trc.parse_bitchat_csv_count)
            tot_df = trc.build_daily_series(tot_entries, blobs, trc.parse_total_json_count)

            self.assertEqual(len(bc_df), 8)  # 9 commits across 8 unique UTC days
            self.assertEqual(int(bc_df["count"].iloc[0]), 260)  # settled same-day value
            self.assertEqual(int(bc_df["count"].iloc[-1]), 340)
            self.assertEqual(int(tot_df["count"].iloc[-1]), 1125)
            self.assertGreaterEqual((bc_df["date"].iloc[-1] - bc_df["date"].iloc[0]).days, 365)

            # Render charts into partial_repo/assets and verify PNG headers + git push
            bc_out = partial_repo / "assets" / "bitchat_relay_count_chart.png"
            tot_out = partial_repo / "assets" / "total_relay_count_chart.png"
            x_bounds = (bc_df["date"].min(), bc_df["date"].max())

            m1 = trc.create_chart(
                bc_df,
                title="BitChat-Compatible Relays Over Time",
                subtitle_prefix="Kind 20000 read/write verified",
                source_file="nostr_relays.csv",
                output_path=bc_out,
                theme=trc.BITCHAT_THEME,
                x_bounds=x_bounds,
                peer_total_df=tot_df,
                dpi=120,
            )
            m2 = trc.create_chart(
                tot_df,
                title="Total Functioning Nostr Relays Over Time",
                subtitle_prefix="WebSocket REQ responsive relays",
                source_file="relay_discovery_results.json",
                output_path=tot_out,
                theme=trc.TOTAL_THEME,
                x_bounds=x_bounds,
                dpi=120,
            )
            self.assertIsNotNone(m1)
            self.assertIsNotNone(m2)
            for png in (bc_out, tot_out):
                data = png.read_bytes()
                self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertGreater(len(data), 10_000)

            # Verify commit + push works seamlessly from a blob:none partial clone
            _git(partial_repo, "add", "assets/")
            _git(
                partial_repo,
                "commit",
                "-m",
                "Update relay count charts",
                env={
                    "GIT_AUTHOR_NAME": "GitHub Action",
                    "GIT_AUTHOR_EMAIL": "action@github.com",
                    "GIT_COMMITTER_NAME": "GitHub Action",
                    "GIT_COMMITTER_EMAIL": "action@github.com",
                },
            )
            _git(partial_repo, "push")

    def test_single_point_and_negative_change_render_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            out1 = Path(tmp) / "single.png"
            single_df = pd.DataFrame({"date": [pd.Timestamp("2026-12-01")], "count": [339]})
            m = trc.create_chart(
                single_df,
                title="Single Point Test",
                subtitle_prefix="Test",
                source_file="test.csv",
                output_path=out1,
                theme=trc.BITCHAT_THEME,
                dpi=100,
            )
            self.assertIsNotNone(m)
            self.assertTrue(out1.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

            out2 = Path(tmp) / "decline.png"
            dates = pd.date_range("2025-01-01", "2026-12-01", freq="15D")
            decline_df = pd.DataFrame(
                {"date": dates, "count": [500 - i * 3 for i in range(len(dates))]}
            )
            m2 = trc.create_chart(
                decline_df,
                title="Declining Trend Test",
                subtitle_prefix="Test",
                source_file="test.csv",
                output_path=out2,
                theme=trc.TOTAL_THEME,
                dpi=100,
            )
            self.assertIsNotNone(m2)
            self.assertLess(m2["delta"], 0)
            self.assertTrue(out2.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main()
