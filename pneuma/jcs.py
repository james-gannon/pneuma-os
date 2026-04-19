"""Canonical JSON serialization (RFC 8785 subset).

We rely on Python's json module with sort_keys=True and compact separators,
which produces a canonical form sufficient for Pneuma's use: manifests only
contain ASCII strings, integers in safe ranges, and booleans. No floating
point appears in the signed subtree — all numeric traits are stored as
stringified decimals to keep canonicalization unambiguous across languages.
"""

from __future__ import annotations

import json
from typing import Any


def canonicalize(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
