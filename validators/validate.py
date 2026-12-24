#!/usr/bin/env python3
"""CLI shim for phrour_sef. Keeps the checkout and vendored paths working.

A vendored copy needs phrour_sef/ beside schemas/ and this file.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if (ROOT / "phrour_sef" / "__init__.py").is_file():
    sys.path.insert(0, str(ROOT))

from phrour_sef import main

if __name__ == "__main__":
    sys.exit(main())
