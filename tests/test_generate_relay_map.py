import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_relay_map as grm  # noqa: E402

HAS_CARTOPY = importlib.util.find_spec("cartopy") is not None
HAS_SCIPY = importlib.util.find_spec("scipy") is not None
HAS_FOLIUM = importlib.util.find_spec("folium") is not None


class RelayMapUnitTests(unittest.TestCase):
    def test_clean_relay_dataframe_filters_invalid_and_non_finite_coords(self):
        df = pd.DataFrame(
            {
                "Relay URL": ["a.example", "b.example", "c.example", "d.example", "e.example"],
                "Latitude": [40.7, 95.0, float("nan"), -27.5, "bad"],
                "Longitude": [-74.0, 10.0, 10.0, 153.0, 0.0],
            }
        )
        cleaned = grm._clean_relay_dataframe(df)
        self.assertEqual(list(cleaned["Relay URL"]), ["a.example", "d.example"])

    def test_haversine_km_accuracy(self):
        # NYC to Newark is ~14 km; NYC to London is ~5570 km
        nyc_newark = grm.haversine_km(40.7128, -74.0060, 40.7357, -74.1724)
        self.assertGreater(nyc_newark, 10.0)
        self.assertLess(nyc_newark, 20.0)

        nyc_london = grm.haversine_km(40.7128, -74.0060, 51.5072, -0.1276)
        self.assertGreater(nyc_london, 5400.0)
        self.assertLess(nyc_london, 5700.0)

    def test_cluster_relays_aggregates_metro_points_and_keeps_distant_hubs_separate(self):
        df = pd.DataFrame(
            {
                "Relay URL": [f"r{i}.example" for i in range(6)],
                "Latitude": [40.7357, 40.7357, 40.7128, 40.7057, 50.1109, 35.6764],
                "Longitude": [-74.1724, -74.1724, -74.0060, -74.0136, 8.6821, 139.6500],
            }
        )
        clusters = grm.cluster_relays(df, radius_km=65.0)
        self.assertEqual(len(clusters), 3)
        self.assertEqual(int(clusters.iloc[0]["count"]), 4)
        self.assertEqual(int(clusters["count"].sum()), 6)

    def test_cluster_relays_handles_empty_dataframe(self):
        empty = pd.DataFrame(columns=["Relay URL", "Latitude", "Longitude"])
        clusters = grm.cluster_relays(empty)
        self.assertTrue(clusters.empty)


class RelayMapRenderTests(unittest.TestCase):
    @unittest.skipUnless(HAS_CARTOPY and HAS_SCIPY, "requires cartopy and scipy")
    def test_static_and_heatmap_render_for_small_and_edge_datasets(self):
        countries = grm._load_country_polygons()
        # Single-point dataset (also tests southern latitude beyond -56)
        single = pd.DataFrame(
            {
                "Relay URL": ["south.example.com"],
                "Latitude": [-62.0],
                "Longitude": [-58.5],
            }
        )
        # Empty dataset
        empty = pd.DataFrame(columns=["Relay URL", "Latitude", "Longitude"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for name, frame in [("single", single), ("empty", empty)]:
                static_out = tmp_dir / f"{name}_static.png"
                heat_out = tmp_dir / f"{name}_heat.png"
                n_s = grm.create_static_map(
                    frame, static_out, countries=countries, updated_date="2026-12-02", dpi=72
                )
                n_h = grm.create_heatmap(
                    frame, heat_out, countries=countries, updated_date="2026-12-02", dpi=72
                )
                self.assertEqual(n_s, len(frame))
                self.assertEqual(n_h, len(frame))
                self.assertTrue(static_out.exists() and static_out.stat().st_size > 1000)
                self.assertTrue(heat_out.exists() and heat_out.stat().st_size > 1000)

    @unittest.skipUnless(HAS_FOLIUM, "requires folium")
    def test_interactive_map_escapes_untrusted_popup_content(self):
        df = pd.DataFrame(
            {
                "Relay URL": ['<img src=x>`${alert(1)}`'],
                "Latitude": [40.7128],
                "Longitude": [-74.0060],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "map.html"
            count = grm.create_interactive_map(df, out)
            self.assertEqual(count, 1)
            html_content = out.read_text(encoding="utf-8")
            self.assertIn("&lt;img", html_content)
            self.assertIn("&#96;&#36;{alert(1)}&#96;", html_content)
            self.assertNotIn("<img src=x>", html_content)


if __name__ == "__main__":
    unittest.main()
