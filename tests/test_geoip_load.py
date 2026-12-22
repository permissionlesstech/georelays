import tempfile
import unittest
from pathlib import Path

from relays_geo_lookup import GeoIPDatabase


class GeoIPLoadTests(unittest.TestCase):
    def test_load_keeps_coordinate_text_and_hashed_city_names(self):
        text = (
            "# comment\n"
            '16777216,16777471,AU,Queensland,,"South Brisbane #2",,-27.4767,153.017,\n'
            "16777472,16778239,CN,Fujian,,Wenquan,,26.0998,119.297,\n"
            "1,2,XX,,,,,\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "geo.csv"
            path.write_text(text, encoding="utf-8")
            db = GeoIPDatabase(str(path))
            db.load()
            self.assertEqual(len(db.starts), 2)
            self.assertEqual(db.lookup("1.0.0.0"), ("-27.4767", "153.017"))
            self.assertEqual(db.lookup("1.0.1.0"), ("26.0998", "119.297"))
            self.assertIsNone(db.lookup("0.0.0.1"))


if __name__ == "__main__":
    unittest.main()
