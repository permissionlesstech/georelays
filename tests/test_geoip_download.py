import gzip
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relays_geo_lookup import GeoIPDatabase


ROWS = "".join(f"{n},{n},XX,,,,,10,20\n" for n in range(5000))


class GeoIPDownloadTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        previous = os.getcwd()
        os.chdir(directory.name)
        self.addCleanup(os.chdir, previous)
        self.db = Path("geo.csv")

    def download(self, payload):
        def fake_urlretrieve(url, filename):
            Path(filename).write_bytes(payload)

        with patch("urllib.request.urlretrieve", fake_urlretrieve):
            GeoIPDatabase(str(self.db)).ensure_db_exists()

    def test_failed_extraction_leaves_no_database_behind(self):
        with self.assertRaises(SystemExit):
            self.download(gzip.compress(ROWS.encode())[:-8])
        self.assertFalse(self.db.exists())

        self.download(gzip.compress(ROWS.encode()))
        self.assertEqual(self.db.read_text(), ROWS)


if __name__ == "__main__":
    unittest.main()
