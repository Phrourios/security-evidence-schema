#!/usr/bin/env python3
"""Validate a SEF record or a dataset manifest, and hash records canonically.

Exit codes:
  0  every file is valid
  1  at least one file is invalid
  2  usage error, unreadable input, unrecognized document, or missing dependency
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = {
    "sef": "sef-1.0.schema.json",
    "dataset": "dataset-1.0.schema.json",
}
SEF_SCHEMAS = {
    "1.0": "sef-1.0.schema.json",
}
RFC3339_DATETIME = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})$"
)
ISO_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


class InputError(Exception):
    """The input cannot be read or identified. The CLI maps this to exit code 2."""


def _schema_dir() -> Path:
    if __package__:
        try:
            from importlib.resources import files

            resource = files(__package__).joinpath("schemas")
            if resource.is_dir():
                return Path(str(resource))
        except (ImportError, ModuleNotFoundError, OSError, TypeError):
            pass
    return ROOT / "schemas"


def _schema_path(name: str) -> Path:
    return _schema_dir() / name


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def pick_schema(document: dict) -> str:
    if "schema_version" in document:
        return "sef"
    if "dataset" in document and "cases" in document:
        return "dataset"
    raise ValueError(
        "cannot tell the document type: no 'schema_version' (SEF) and no 'dataset' key (manifest)"
    )


def schema_version_error(document: dict) -> str | None:
    """Return a clear error for a schema version this validator cannot dispatch."""
    version = document.get("schema_version")
    if not isinstance(version, str):
        return None
    if not version.startswith("1."):
        return f"unsupported major schema_version {version}; this validator supports 1.x"
    if re.fullmatch(r"1\.[0-9]+", version) and version not in SEF_SCHEMAS:
        supported = ", ".join(sorted(SEF_SCHEMAS))
        return (
            f"schema_version {version} needs a sef-{version} schema; "
            f"this validator ships {supported}"
        )
    return None


def _is_rfc3339_datetime(value: Any) -> bool:
    if not isinstance(value, str) or not RFC3339_DATETIME.match(value):
        return False
    candidate = value
    if candidate[-1] in "Zz":
        candidate = candidate[:-1] + "+00:00"
    if candidate[10] == "t":
        candidate = candidate[:10] + "T" + candidate[11:]
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return True


def _is_iso_date(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_DATE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _format_checker():
    """Format checks that work with bare jsonschema and no format extras."""
    from jsonschema import FormatChecker

    checker = FormatChecker()
    checker.checks("date-time")(_is_rfc3339_datetime)
    checker.checks("date")(_is_iso_date)
    return checker


def semantic_errors(document: dict, schema_name: str) -> list[str]:
    """Checks the JSON Schema cannot express."""
    errors: list[str] = []
    if schema_name != "sef":
        return errors

    evidence = document.get("evidence", [])
    ids = [item.get("id") for item in evidence if isinstance(item, dict)]
    seen: set[str] = set()
    for item_id in ids:
        if item_id in seen:
            errors.append(f"duplicate evidence id: {item_id}")
        seen.add(item_id)

    for finding in document.get("findings", []):
        if not isinstance(finding, dict):
            continue
        rule = finding.get("rule_id", "?")
        status = finding.get("status")
        refs = finding.get("evidence", [])
        if status in {"confirmed", "likely"} and not refs:
            errors.append(
                f"finding {rule} is {status} but cites no evidence; cite an ev- id or lower the status"
            )
        for ref in refs:
            if ref not in seen:
                errors.append(f"finding {rule} cites unknown evidence id: {ref}")
    return errors


def _document_errors(document: Any, schema_name: str) -> list[str]:
    from jsonschema import Draft202012Validator

    if not isinstance(document, dict):
        return ["top level must be a JSON object"]
    schema_file = SCHEMAS[schema_name]
    if schema_name == "sef":
        version_error = schema_version_error(document)
        if version_error:
            return [version_error]
        version = document.get("schema_version")
        if isinstance(version, str):
            schema_file = SEF_SCHEMAS.get(version, schema_file)
    schema = load_json(_schema_path(schema_file))
    validator = Draft202012Validator(schema, format_checker=_format_checker())

    errors: list[str] = []
    for error in sorted(validator.iter_errors(document), key=lambda item: list(item.path)):
        where = "/".join(str(part) for part in error.path) or "<root>"
        errors.append(f"{schema_name} {where}: {error.message}")
    errors.extend(semantic_errors(document, schema_name))
    return errors


def validate_record(document: Any) -> list[str]:
    """Validate one SEF record. Returns error messages; an empty list means valid."""
    return _document_errors(document, "sef")


def validate_manifest(document: Any) -> list[str]:
    """Validate one SEF dataset manifest. Returns error messages; an empty list means valid."""
    return _document_errors(document, "dataset")


def validate_file(path: Path, schema_choice: str | None) -> list[str]:
    try:
        document = load_json(path)
    except json.JSONDecodeError as exc:
        return [f"{path}: not valid JSON: {exc}"]
    except OSError as exc:
        raise InputError(f"cannot read file: {exc.strerror or exc}") from exc
    if not isinstance(document, dict):
        return [f"{path}: top level must be a JSON object"]
    try:
        schema_name = schema_choice or pick_schema(document)
    except ValueError as exc:
        raise InputError(str(exc)) from exc
    return [f"{path}: {message}" for message in _document_errors(document, schema_name)]


def _jcs_number(value: int | float) -> str:
    """Serialize a JSON number as ECMAScript Number::toString (RFC 8785 section 3.2.2.3)."""
    if isinstance(value, bool):
        raise TypeError("boolean is not a number")
    if isinstance(value, int):
        try:
            number = float(value)
        except OverflowError as exc:
            raise ValueError("integer is outside IEEE 754 double precision") from exc
        if number != value:
            raise ValueError("integer is outside IEEE 754 double precision")
    else:
        number = value
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    if number == 0:
        return "0"
    text = repr(number)
    sign = "-" if text.startswith("-") else ""
    body = text[1:] if sign else text
    if "e" in body:
        mantissa, exponent_text = body.split("e", 1)
        exponent = int(exponent_text)
    else:
        mantissa, exponent = body, 0
    if "." in mantissa:
        whole, fraction = mantissa.split(".", 1)
    else:
        whole, fraction = mantissa, ""
    raw_digits = whole + fraction
    stripped = raw_digits.lstrip("0")
    if not stripped:
        return "0"
    leading_zeros = len(raw_digits) - len(stripped)
    digits = stripped.rstrip("0")
    n = len(whole) + exponent - leading_zeros
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        exponent_value = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "")
        out += "e" + ("+" if exponent_value >= 0 else "-") + str(abs(exponent_value))
    return sign + out


def _jcs_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("lone surrogate in JSON string") from exc
    return json.dumps(value, ensure_ascii=False)


def _jcs_value(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_value(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("object keys must be strings")
        for key in value:
            _jcs_string(key)
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(key) + ":" + _jcs_value(value[key]) for key in keys) + "}"
    raise TypeError(f"unsupported value type: {type(value).__name__}")


def canonical_bytes(document: Any) -> bytes:
    """Serialize a JSON value with RFC 8785 JSON Canonicalization Scheme as UTF-8 bytes."""
    return _jcs_value(document).encode("utf-8")


def record_sha256(document: Any) -> str:
    """Return the lowercase hex SHA-256 of the RFC 8785 canonical record bytes."""
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sef-validate",
        description="Validate SEF records and dataset manifests against the versioned schemas.",
    )
    parser.add_argument("files", nargs="+", type=Path, help="JSON file to validate")
    parser.add_argument(
        "--schema",
        choices=sorted(SCHEMAS),
        help="Force a schema instead of detecting it from the document",
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable result on stdout")
    parser.add_argument("--version", action="version", version=f"sef-validate {VERSION}")
    args = parser.parse_args(argv)

    try:
        import jsonschema  # noqa: F401
    except ImportError:
        print(
            "sef-validate: the 'jsonschema' package is missing. "
            "Install it with: python3 -m pip install jsonschema",
            file=sys.stderr,
        )
        return 2

    all_errors: list[str] = []
    usage_error = False
    results = []
    for path in args.files:
        if not path.is_file():
            errors = [f"{path}: not a file"]
            usage_error = True
        else:
            try:
                errors = validate_file(path, args.schema)
            except InputError as exc:
                errors = [f"{path}: {exc}"]
                usage_error = True
        all_errors.extend(errors)
        results.append({"file": str(path), "valid": not errors, "errors": errors})

    if args.json:
        print(json.dumps({"valid": not all_errors, "results": results}, indent=2, sort_keys=True))
    else:
        for result in results:
            if result["valid"]:
                print(f"valid   {result['file']}")
            else:
                for error in result["errors"]:
                    print(f"invalid {error}")
    if usage_error:
        return 2
    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(main())
