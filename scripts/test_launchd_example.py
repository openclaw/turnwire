import plistlib
from pathlib import Path
import unittest


EXAMPLE = Path(__file__).resolve().parents[1] / "packaging/launchd/org.openclaw.turnwire-tunnel.plist.example"


class LaunchdExampleTest(unittest.TestCase):
    def test_file_logging_requires_an_operator_selected_path(self):
        with EXAMPLE.open("rb") as stream:
            job = plistlib.load(stream)
        for key in ("StandardOutPath", "StandardErrorPath"):
            with self.subTest(key=key):
                self.assertNotIn(key, job)
