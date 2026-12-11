"""Exact parent role/action matrix. Unknown rows and configuration drift fail closed."""

from __future__ import annotations

import json
from pathlib import Path
from types import MappingProxyType

from authsvc.core.errors import ConfigError

ROLE_IDS = MappingProxyType({"administrator": 1, "operator": 2, "observer": 3})
ROLES = ("observer", "operator", "administrator")
EXPECTED_CELLS = (
    ("Y", "Y", "Y"),
    ("N", "Y-assigned", "Y"),
    ("N", "N", "Y"),
    ("N", "Y-assigned", "Y"),
    ("N", "N", "Y-explicit"),
    ("N", "N", "N"),
    ("Y-accessible", "Y-assigned", "Y"),
    ("N", "N", "Y"),
    ("N", "Y-assigned", "Y"),
    ("N", "N", "Y-write-only"),
    ("N", "Y-own-assigned", "Y"),
    ("N", "Y-assigned-no-side-effects", "Y"),
    ("N", "N", "Y"),
)


def load_matrix(path: Path | None = None) -> MappingProxyType:
    """Load and verify all 39 cells against the frozen parent contract."""
    source = path or Path(__file__).resolve().parents[3] / "config" / "role_actions.json"
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
        if set(document) != {"default_deny", "rows"} or document["default_deny"] is not True:
            raise ValueError
        rows = document["rows"]
        if not isinstance(rows, list) or len(rows) != len(EXPECTED_CELLS):
            raise ValueError
        result = {}
        for index, (row, expected) in enumerate(zip(rows, EXPECTED_CELLS, strict=True), 1):
            action_id = f"RA-{index:02}"
            if set(row) != {"id", *ROLES} or row["id"] != action_id:
                raise ValueError
            if tuple(row[role] for role in ROLES) != expected:
                raise ValueError
            result[action_id] = MappingProxyType(dict(zip(ROLES, expected, strict=True)))
        return MappingProxyType(result)
    except OSError, ValueError, TypeError, KeyError:
        raise ConfigError(
            "Role action matrix is missing or differs from the parent contract."
        ) from None
