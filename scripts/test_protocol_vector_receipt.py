"""Synthetic metadata tests for the protocol case inventory."""
import contextlib
import io
import json
import sys
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import protocol_vector_receipt as receipt

SOURCE = "a" * 40


class ProtocolVectorReceiptTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.corpus = self.root / "corpus.json"
        self.output = self.root / "receipt.json"
        self.drift = None
        (self.root / ".python-version").write_text(sys.version.split()[0], encoding="utf-8")
        for paths in receipt.LOCKS.values():
            for name in paths:
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(("synthetic " + name).encode())
        self.data = {"baseline_source_revision": "b" * 40, "corpus_version": "fixture-v1",
                     "protocol": "synthetic", "cases": [
                         {"id": "shared-one", "owner": "shared"},
                         {"id": "python-one", "owner": "python"},
                         {"id": "openmls-one", "owner": "openmls"},
                     ]}

    def run_cli(self, lane="python", raw=None):
        if raw is None:
            raw = json.dumps(self.data).encode()
        self.corpus.write_bytes(raw)
        commands = {("git", "rev-parse", "HEAD"): SOURCE, ("git", "status", "--porcelain"): "",
                    ("uv", "--version"): "uv synthetic", ("rustc", "--version"): "rustc synthetic",
                    ("cargo", "--version"): "cargo synthetic"}
        args = ["protocol_vector_receipt.py", "--lane", lane, "--source-sha", SOURCE,
                "--output", str(self.output)]

        def committed(command, *, cwd):
            self.assertEqual(cwd, self.root)
            self.assertEqual(command[:3], ["git", "cat-file", "blob"])
            revision, name = command[3].split(":", 1)
            self.assertEqual(revision, SOURCE)
            content = (cwd / name).read_bytes()
            return content + b"\n" if name == self.drift else content

        with patch.object(receipt, "ROOT", self.root), patch.object(receipt, "CORPUS", self.corpus), \
                patch.object(receipt, "output", side_effect=lambda *args: commands[args]), \
                patch.object(receipt.subprocess, "check_output", side_effect=committed), \
                patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            receipt.main()
        return raw

    def test_each_lane_projects_only_shared_and_own_cases(self):
        for lane, own in (("python", "python-one"), ("openmls", "openmls-one")):
            with self.subTest(lane=lane):
                raw = self.run_cli(lane)
                result = json.loads(self.output.read_bytes())
                self.assertEqual(result, {
                    "schema_version": 1, "source_sha": SOURCE, "corpus_baseline_source_sha": "b" * 40,
                    "corpus_version": "fixture-v1", "corpus_sha256": sha256(raw).hexdigest(),
                    "protocol": "synthetic", "lane": lane,
                    "toolchain": ({"python": sys.version.split()[0], "uv": "uv synthetic"} if lane == "python"
                                  else {"python": sys.version.split()[0], "rustc": "rustc synthetic",
                                        "cargo": "cargo synthetic"}),
                    "locks_sha256": {name: sha256((self.root / name).read_bytes()).hexdigest()
                                     for name in receipt.LOCKS[lane]},
                    "cases": [{"id": "shared-one", "owner": "shared", "status": "passed"},
                              {"id": own, "owner": lane, "status": "passed"}],
                })

    def test_duplicate_missing_and_unowned_cases_fail_without_receipt(self):
        invalid = [
            [{"id": "same", "owner": "python"}, {"id": "same", "owner": "python"}],
            [{"id": "same", "owner": "python"}, {"id": "same", "owner": "openmls"}],
            [{"owner": "python"}],
            [{"id": "", "owner": "python"}],
            [{"id": " ", "owner": "python"}],
            [{"id": " padded", "owner": "python"}],
            [{"id": 3, "owner": "python"}],
            [{"id": "valid", "owner": "python"}, None],
            [{"id": "shared", "owner": "shared"}, {"id": "same", "owner": "openmls"},
             {"id": "same", "owner": "openmls"}],
            [{"id": "case"}],
            [{"id": "case", "owner": "unknown"}],
            [{"id": "case", "owner": "openmls"}],
            [],
        ]
        for cases in invalid:
            with self.subTest(cases=cases):
                self.output.unlink(missing_ok=True)
                self.data["cases"] = cases
                with self.assertRaises(SystemExit) as failure:
                    self.run_cli()
                self.assertEqual(failure.exception.code, 2)
                self.assertFalse(self.output.exists())

    def test_ambiguous_identifier_fails_before_lane_selection(self):
        raw = json.dumps(self.data).replace('"id": "shared-one"', '"id": "other", "id": "shared-one"')
        with self.assertRaises(SystemExit) as failure:
            self.run_cli("openmls", raw.encode())
        self.assertEqual(failure.exception.code, 2)
        self.assertFalse(self.output.exists())

    def test_clean_status_does_not_hide_different_checkout_bytes(self):
        for lane, paths in receipt.LOCKS.items():
            for name in (self.corpus.name, *paths):
                with self.subTest(lane=lane, name=name):
                    self.output.unlink(missing_ok=True)
                    self.drift = name
                    with self.assertRaises(SystemExit) as failure:
                        self.run_cli(lane)
                    self.assertEqual(failure.exception.code, 2)
                    self.assertFalse(self.output.exists())

    def test_missing_case_list_fails_without_receipt(self):
        del self.data["cases"]
        with self.assertRaises(SystemExit) as failure:
            self.run_cli()
        self.assertEqual(failure.exception.code, 2)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
