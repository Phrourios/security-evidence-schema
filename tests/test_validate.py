"""Tests for the SEF validator. No network, fixtures only."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "validators" / "validate.py"
EXAMPLES = ROOT / "examples"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(VALIDATOR), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class ExampleTests(unittest.TestCase):
    def test_every_example_validates(self):
        files = sorted(str(path) for path in EXAMPLES.glob("*.json"))
        self.assertGreaterEqual(len(files), 6, "expected one example per project domain")
        result = run(*files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_json_output_is_a_single_document(self):
        target = EXAMPLES / "patchscope-binary-change.json"
        result = run(str(target), "--json")
        payload = json.loads(result.stdout)
        self.assertTrue(payload["valid"])
        self.assertEqual(len(payload["results"]), 1)


class RejectionTests(unittest.TestCase):
    def mutate(self, name: str, change) -> Path:
        document = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
        change(document)
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(document, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return Path(handle.name)

    def test_missing_limitations_fails(self):
        path = self.mutate("malcap-behavior.json", lambda doc: doc.pop("limitations"))
        result = run(str(path))
        self.assertEqual(result.returncode, 1)
        self.assertIn("limitations", result.stdout)

    def test_bad_severity_fails(self):
        def change(doc):
            doc["findings"][0]["severity"] = "severe"

        result = run(str(self.mutate("malcap-behavior.json", change)))
        self.assertEqual(result.returncode, 1)

    def test_dangling_evidence_reference_fails(self):
        def change(doc):
            doc["findings"][0]["evidence"] = ["ev-missing"]

        result = run(str(self.mutate("patchscope-binary-change.json", change)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("unknown evidence id", result.stdout)

    def test_confirmed_finding_without_evidence_fails(self):
        def change(doc):
            doc["findings"][0]["status"] = "confirmed"
            doc["findings"][0]["evidence"] = []
            doc["evidence"] = []

        result = run(str(self.mutate("patchscope-binary-change.json", change)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("cites no evidence", result.stdout)


    def test_unknown_dataset_kind_fails(self):
        document = json.loads((EXAMPLES / "dataset-manifest.json").read_text(encoding="utf-8"))
        document["cases"][0]["kind"] = "probably-bad"
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(document, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        result = run(handle.name)
        self.assertEqual(result.returncode, 1)
        self.assertIn("kind", result.stdout)

    def test_bad_schema_version_fails(self):
        def change(doc):
            doc["schema_version"] = "2.0"

        result = run(str(self.mutate("firmware-sentinel-lineage.json", change)))
        self.assertEqual(result.returncode, 1)


class UsageTests(unittest.TestCase):
    def test_help_and_version(self):
        self.assertEqual(run("--help").returncode, 0)
        self.assertIn("0.1.0", run("--version").stdout)

    def test_missing_file_reports_it(self):
        result = run("/nonexistent/record.json")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a file", result.stdout)

    def test_unknown_document_type_is_refused(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"hello": "world"}, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        result = run(handle.name)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
