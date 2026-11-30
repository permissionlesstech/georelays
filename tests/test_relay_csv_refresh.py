import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "relays_geo_lookup.py"


class RelayCsvRefreshTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "geo.csv"
        self.output = self.root / "relays.csv"
        self.output.write_text("Relay URL,Latitude,Longitude\nold.example,1,2\n")
        self.previous = self.output.read_bytes()

    def run_lookup(self, ip_range, urls):
        self.db.write_text(f"{ip_range},{ip_range},XX,,,,,10,20\n")
        return subprocess.run(
            [sys.executable, SCRIPT, self.output, "--db", self.db],
            input=urls, text=True, capture_output=True, timeout=10,
        )

    def test_empty_input_preserves_previous_csv(self):
        result = self.run_lookup(2130706433, "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No relay URLs supplied", result.stderr)
        self.assertEqual(self.output.read_bytes(), self.previous)

    def test_no_locations_preserves_previous_csv(self):
        result = self.run_lookup(1, "127.0.0.1\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No relays could be geolocated", result.stderr)
        self.assertEqual(self.output.read_bytes(), self.previous)

    def test_success_replaces_previous_csv(self):
        self.output.chmod(0o640)
        result = self.run_lookup(2130706433, "127.0.0.1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o640)
        with self.output.open(newline="") as stream:
            self.assertEqual(
                list(csv.reader(stream)),
                [["Relay URL", "Latitude", "Longitude"], ["127.0.0.1", "10", "20"]],
            )
