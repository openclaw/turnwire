import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


SCRIPT = Path(__file__).with_name("notarize-macos.sh")


@unittest.skipUnless(Path("/bin/bash").is_file(), "requires Bash")
class SearchListTest(unittest.TestCase):
    def run_until_identity_lookup(self, original, *, list_error=False):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tools = work / "bin"
            scratch = work / "runner"
            tools.mkdir()
            scratch.mkdir()
            for name in ("awk", "base64", "mktemp", "rm", "sed"):
                (tools / name).symlink_to(shutil.which(name))

            (tools / "python3").symlink_to(sys.executable)

            def executable(name, text):
                path = tools / name
                path.write_text(text)
                path.chmod(0o700)

            executable("uname", "#!/bin/sh\necho Darwin\n")
            executable("openssl", "#!/bin/sh\necho fixture-password\n")
            executable("security", "#!/usr/bin/env python3\n" + textwrap.dedent("""
                import json
                import os
                import sys

                args = sys.argv[1:]
                with open(os.environ["CALLS"], "a") as f:
                    f.write(json.dumps(args) + "\\n")
                if args == ["list-keychains", "-d", "user"]:
                    if os.environ["LIST_ERROR"] == "yes":
                        sys.exit(19)
                    for path in json.loads(os.environ["ORIGINAL"]):
                        print('    "' + path + '"')
                # An empty identity result stops the helper before signing.
            """))
            calls = work / "calls"
            env = {
                "PATH": str(tools), "HOME": str(work), "RUNNER_TEMP": str(scratch),
                "GITHUB_ACTIONS": "true", "CALLS": str(calls),
                "ORIGINAL": json.dumps(original), "LIST_ERROR": "yes" if list_error else "no",
                "MACOS_SIGNING_P12": "Zml4dHVyZQ==", "MACOS_SIGNING_P12_PASSWORD": "fixture",
                "ASC_KEY_ID": "fixture", "ASC_ISSUER_ID": "fixture", "ASC_PRIVATE_KEY_P8": "fixture",
            }
            result = subprocess.run(["/bin/bash", SCRIPT, work / "fixture"], env=env,
                                    text=True, capture_output=True, timeout=10)
            records = [json.loads(line) for line in calls.read_text().splitlines()]
            self.assertEqual(list(scratch.iterdir()), [], result.stderr)
            return result, records

    def test_empty_and_nonempty_search_lists_are_restored(self):
        for original in ([], ["first keychain", "second keychain"]):
            with self.subTest(original=original):
                result, calls = self.run_until_identity_lookup(original)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Expected Developer ID identity missing", result.stderr)
                created, = (call[-1] for call in calls if call[0] == "create-keychain")
                selections = [call[3:] for call in calls if call[:3] == ["list-keychains", "-d", "user"]]
                self.assertEqual(selections, [[], ["-s", created, *original], ["-s", *original]])
                self.assertIn(["delete-keychain", created], calls)

    def test_failed_search_list_read_aborts_before_changes(self):
        result, calls = self.run_until_identity_lookup([], list_error=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [["list-keychains", "-d", "user"]])
