"""Tests for the SEF validator and canonical record hashing. No network, fixtures only."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "validators" / "validate.py"
EXAMPLES = ROOT / "examples"
sys.path.insert(0, str(ROOT))

import phrour_sef as sef  # noqa: E402


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(VALIDATOR), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def write_temp(test: unittest.TestCase, document: dict) -> Path:
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(document, handle)
    handle.close()
    test.addCleanup(Path(handle.name).unlink)
    return Path(handle.name)


class ExampleTests(unittest.TestCase):
    def test_every_example_validates(self):
        files = sorted(str(path) for path in EXAMPLES.glob("*.json"))
        self.assertGreaterEqual(len(files), 6, "expected one example per project domain")
        result = run(*files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_json_output_is_a_single_document(self):
        target = EXAMPLES / "exploitgraph-assess.json"
        result = run(str(target), "--json")
        payload = json.loads(result.stdout)
        self.assertTrue(payload["valid"])
        self.assertEqual(len(payload["results"]), 1)

    def test_dataset_manifest_validates_with_forced_schema(self):
        target = EXAMPLES / "dataset-manifest.json"
        result = run(str(target), "--schema", "dataset")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_readme_example_validates(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        match = re.search(r"```json\n(.*?)\n```", readme, re.DOTALL)
        self.assertIsNotNone(match, "README must contain one JSON record example")
        document = json.loads(match.group(1))
        self.assertEqual(sef.validate_record(document), [])
        example = json.loads((EXAMPLES / "exploitgraph-assess.json").read_text(encoding="utf-8"))
        self.assertEqual(document, example)

    def test_vendored_layout_runs_from_another_cwd(self):
        vendor = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, vendor, True)
        shutil.copytree(ROOT / "phrour_sef", vendor / "phrour_sef")
        shutil.copytree(ROOT / "schemas", vendor / "schemas")
        (vendor / "validators").mkdir()
        shutil.copy(ROOT / "validators" / "validate.py", vendor / "validators" / "validate.py")
        record = vendor / "record.json"
        shutil.copy(EXAMPLES / "exploitgraph-assess.json", record)
        result = subprocess.run(
            [sys.executable, str(vendor / "validators" / "validate.py"), str(record)],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_clean_run_records_one_no_finding_item(self):
        document = json.loads((EXAMPLES / "malcap-behavior.json").read_text(encoding="utf-8"))
        document["findings"] = [
            {
                "rule_id": "MC-CLEAN-001",
                "title": "No behavior finding in the fixture",
                "severity": "info",
                "confidence": 0.0,
                "status": "no_finding",
                "evidence": [],
            }
        ]
        document["evidence"] = []
        document["limitations"] = ["The check ran offline against one fixture only."]
        self.assertEqual(sef.validate_record(document), [])


class RejectionTests(unittest.TestCase):
    def record_errors(self, name: str, change) -> str:
        document = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
        change(document)
        return "\n".join(sef.validate_record(document))

    def manifest_errors(self, change) -> str:
        document = json.loads((EXAMPLES / "dataset-manifest.json").read_text(encoding="utf-8"))
        change(document)
        return "\n".join(sef.validate_manifest(document))

    def test_cli_exit_code_one_for_invalid_record(self):
        document = json.loads((EXAMPLES / "malcap-behavior.json").read_text(encoding="utf-8"))
        document["findings"][0]["severity"] = "severe"
        result = run(str(write_temp(self, document)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("severity", result.stdout)

    def test_missing_limitations_fails(self):
        errors = self.record_errors("malcap-behavior.json", lambda doc: doc.pop("limitations"))
        self.assertIn("limitations", errors)

    def test_empty_limitations_fails(self):
        def change(doc):
            doc["limitations"] = []

        self.assertIn("limitations", self.record_errors("malcap-behavior.json", change))

    def test_empty_findings_fails(self):
        def change(doc):
            doc["findings"] = []

        self.assertIn("findings", self.record_errors("malcap-behavior.json", change))

    def test_bad_severity_fails(self):
        def change(doc):
            doc["findings"][0]["severity"] = "severe"

        self.assertIn("severity", self.record_errors("malcap-behavior.json", change))

    def test_dangling_evidence_reference_fails(self):
        def change(doc):
            doc["findings"][0]["evidence"] = ["ev-missing"]

        errors = self.record_errors("malcap-behavior.json", change)
        self.assertIn("unknown evidence id", errors)

    def test_duplicate_evidence_id_fails(self):
        def change(doc):
            duplicate = dict(doc["evidence"][0])
            duplicate["location"] = "telemetry/process.jsonl:99"
            doc["evidence"].append(duplicate)

        self.assertIn("duplicate evidence id", self.record_errors("malcap-behavior.json", change))

    def test_confirmed_finding_without_evidence_fails(self):
        def change(doc):
            doc["findings"][0]["status"] = "confirmed"
            doc["findings"][0]["evidence"] = []
            doc["evidence"] = []

        errors = self.record_errors("malcap-behavior.json", change)
        self.assertIn("cites no evidence", errors)

    def test_truncated_sha256_fails(self):
        def change(doc):
            doc["subject"]["sha256"] = "94f5..."

        self.assertIn("sha256", self.record_errors("malcap-behavior.json", change))

    def test_uppercase_sha256_fails(self):
        def change(doc):
            doc["subject"]["sha256"] = doc["subject"]["sha256"].upper()

        self.assertIn("sha256", self.record_errors("malcap-behavior.json", change))

    def test_environment_hash_prefix_is_accepted(self):
        def change(doc):
            doc["analysis"]["environment_hash"] = "sha256:" + "a" * 64

        self.assertEqual(self.record_errors("malcap-behavior.json", change), "")

    def test_environment_hash_bad_length_fails(self):
        def change(doc):
            doc["analysis"]["environment_hash"] = "sha256:" + "a" * 63

        self.assertIn("environment_hash", self.record_errors("malcap-behavior.json", change))

    def test_malformed_timestamp_fails(self):
        def change(doc):
            doc["analysis"]["timestamp"] = "not-a-timestamp"

        self.assertIn("timestamp", self.record_errors("malcap-behavior.json", change))

    def test_impossible_timestamp_fails(self):
        def change(doc):
            doc["analysis"]["timestamp"] = "2026-02-30T21:00:00Z"

        self.assertIn("date-time", self.record_errors("malcap-behavior.json", change))

    def test_unknown_key_fails(self):
        def change(doc):
            doc["unexpected"] = 1

        self.assertIn("unexpected", self.record_errors("malcap-behavior.json", change))

    def test_unknown_dataset_kind_fails(self):
        def change(doc):
            doc["cases"][0]["kind"] = "probably-bad"

        self.assertIn("kind", self.manifest_errors(change))

    def test_bad_dataset_date_fails(self):
        def change(doc):
            doc["created"] = "2026-13-01"

        errors = self.manifest_errors(change)
        self.assertIn("created", errors)
        self.assertIn("date", errors)

    def test_bad_schema_version_fails(self):
        def change(doc):
            doc["schema_version"] = "2.0"

        errors = self.record_errors("firmware-sentinel-lineage.json", change)
        self.assertIn("unsupported major schema_version 2.0", errors)

    def test_newer_minor_schema_version_fails(self):
        def change(doc):
            doc["schema_version"] = "1.1"

        errors = self.record_errors("firmware-sentinel-lineage.json", change)
        self.assertIn("needs a sef-1.1 schema", errors)


class UsageTests(unittest.TestCase):
    def test_help_and_version(self):
        self.assertEqual(run("--help").returncode, 0)
        self.assertIn("1.0.0", run("--version").stdout)

    def test_missing_file_is_usage_error(self):
        result = run("/nonexistent/record.json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a file", result.stdout)

    def test_missing_file_json_output(self):
        result = run("/nonexistent/record.json", "--json")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["valid"])
        self.assertIn("not a file", payload["results"][0]["errors"][0])

    def test_unknown_document_type_is_usage_error(self):
        result = run(str(write_temp(self, {"hello": "world"})))
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot tell the document type", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_unknown_document_type_json_output(self):
        result = run(str(write_temp(self, {"hello": "world"})), "--json")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["valid"])
        self.assertIn("cannot tell the document type", payload["results"][0]["errors"][0])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read any file")
    def test_unreadable_file_is_usage_error(self):
        path = write_temp(self, {"schema_version": "1.0"})
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        result = run(str(path))
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read file", result.stdout)


class CanonicalHashTests(unittest.TestCase):
    def test_canonical_bytes_sorts_keys_and_removes_whitespace(self):
        value = {"b": 1, "a": [True, None, "x"]}
        self.assertEqual(sef.canonical_bytes(value), b'{"a":[true,null,"x"],"b":1}')

    def test_unicode_keys_sort_by_utf16_code_units(self):
        value = {"\uffff": 1, "\U00010000": 2}
        expected = '{"\U00010000":2,"\uffff":1}'.encode("utf-8")
        self.assertEqual(sef.canonical_bytes(value), expected)

    def test_rfc8785_main_example(self):
        string = json.loads('"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/"')
        value = {
            "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27],
            "string": string,
            "literals": [None, True, False],
        }
        expected = (
            '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,'
            '0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
        )
        self.assertEqual(sef.canonical_bytes(value).decode("utf-8"), expected)

    def test_rfc8785_appendix_b_number_vectors(self):
        vectors = [
            ("0000000000000000", "0"),
            ("8000000000000000", "0"),
            ("0000000000000001", "5e-324"),
            ("8000000000000001", "-5e-324"),
            ("7fefffffffffffff", "1.7976931348623157e+308"),
            ("ffefffffffffffff", "-1.7976931348623157e+308"),
            ("4340000000000000", "9007199254740992"),
            ("c340000000000000", "-9007199254740992"),
            ("4430000000000000", "295147905179352830000"),
            ("44b52d02c7e14af5", "9.999999999999997e+22"),
            ("44b52d02c7e14af6", "1e+23"),
            ("44b52d02c7e14af7", "1.0000000000000001e+23"),
            ("444b1ae4d6e2ef4e", "999999999999999700000"),
            ("444b1ae4d6e2ef4f", "999999999999999900000"),
            ("444b1ae4d6e2ef50", "1e+21"),
            ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
            ("3eb0c6f7a0b5ed8d", "0.000001"),
            ("41b3de4355555553", "333333333.3333332"),
            ("41b3de4355555554", "333333333.33333325"),
            ("41b3de4355555555", "333333333.3333333"),
            ("41b3de4355555556", "333333333.3333334"),
            ("41b3de4355555557", "333333333.33333343"),
            ("becbf647612f3696", "-0.0000033333333333333333"),
            ("43143ff3c1cb0959", "1424953923781206.2"),
        ]
        for hex_value, expected in vectors:
            with self.subTest(hex=hex_value):
                number = struct.unpack(">d", bytes.fromhex(hex_value))[0]
                self.assertEqual(sef.canonical_bytes(number).decode("utf-8"), expected)

    def test_non_finite_numbers_fail(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sef.canonical_bytes({"n": value})

    def test_lone_surrogates_fail(self):
        with self.assertRaises(ValueError):
            sef.canonical_bytes({"s": "\ud800"})
        with self.assertRaises(ValueError):
            sef.canonical_bytes({"\ud800": 1})

    def test_canonical_hash_works_with_stdlib_only(self):
        code = (
            f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
            "import phrour_sef; print(phrour_sef.record_sha256({'a': 1}))"
        )
        result = subprocess.run(
            [sys.executable, "-S", "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout.strip(), r"^[a-f0-9]{64}$")

    def test_jcs_number_formatting(self):
        values = [
            333333333.33333329,
            1e30,
            4.50,
            2e-3,
            1e-27,
            0.0,
            -0.0,
            1.0,
            100,
            1e-6,
            1e-7,
            1e21,
        ]
        expected = (
            "[333333333.3333333,1e+30,4.5,0.002,1e-27,0,0,1,100,"
            "0.000001,1e-7,1e+21]"
        )
        self.assertEqual(sef.canonical_bytes(values).decode("utf-8"), expected)

    def test_string_escapes_follow_rfc8785(self):
        value = {"s": 'a"b\\c\n\x0f'}
        self.assertEqual(
            sef.canonical_bytes(value),
            b'{"s":"a\\"b\\\\c\\n\\u000f"}',
        )

    def test_record_sha256_ignores_key_order(self):
        first = {"b": 1, "a": {"d": 2, "c": 3}}
        second = {"a": {"c": 3, "d": 2}, "b": 1}
        expected_bytes = b'{"a":{"c":3,"d":2},"b":1}'
        self.assertEqual(sef.canonical_bytes(first), expected_bytes)
        self.assertEqual(sef.record_sha256(first), sef.record_sha256(second))
        self.assertEqual(sef.record_sha256(first), hashlib.sha256(expected_bytes).hexdigest())
        self.assertRegex(sef.record_sha256(first), r"^[a-f0-9]{64}$")

    def test_integer_outside_double_precision_fails(self):
        with self.assertRaises(ValueError):
            sef.canonical_bytes({"n": 2**60 + 1})

    def test_validate_record_api(self):
        document = json.loads((EXAMPLES / "malcap-behavior.json").read_text(encoding="utf-8"))
        self.assertEqual(sef.validate_record(document), [])
        document["findings"][0]["severity"] = "severe"
        errors = sef.validate_record(document)
        self.assertTrue(errors)
        self.assertIn("severity", errors[0])


if __name__ == "__main__":
    unittest.main()
