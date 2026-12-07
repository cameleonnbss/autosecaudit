"""Baseline comparison between two AutoSecAudit runs.

A baseline is simply a previous JSON report (or a bare list of finding
entries). Comparing today's findings to it separates what is *new* from what
was already known, so a re-scan of the same target can focus on regressions
instead of re-reading the whole report.

Fingerprints are stable across runs: they hash the normalized title, endpoint,
parameter and module, so cosmetic changes (severity re-scoring, wording of the
evidence) do not turn a known finding into a new one. Baseline files produced
by an export that already stores ``fingerprint`` are matched on that value.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence

FINGERPRINT_FIELDS = ("title", "endpoint", "parameter", "module")
FINGERPRINT_LENGTH = 16

_SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


class BaselineError(ValueError):
    """Raised when a baseline file cannot be read or is malformed."""


def _normalize(value: Any) -> str:
    """Lowercase and collapse whitespace so trivial edits keep matching."""
    if value is None:
        return ""
    return " ".join(str(value).split()).strip().lower()


def _as_item(item: Any) -> Dict[str, Any]:
    """A finding as a plain dict (``Finding`` objects are converted)."""
    if isinstance(item, dict):
        return dict(item)
    to_dict = getattr(item, "to_dict", None)
    if callable(to_dict):
        data = to_dict()
        if isinstance(data, dict):
            return data
    raise TypeError(f"expected a finding dict or Finding, got {type(item)!r}")


def finding_fingerprint(item: Any) -> str:
    """Stable 16-hex-char fingerprint of one finding.

    Identical whether computed from a :class:`Finding` or from a finding dict
    loaded from a JSON report.
    """
    data = _as_item(item)
    material = "\x1f".join(_normalize(data.get(key, ""))
                           for key in FINGERPRINT_FIELDS)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:FINGERPRINT_LENGTH]


def _entry_fingerprint(entry: Dict[str, Any]) -> str:
    """Use a stored fingerprint when present, otherwise recompute it."""
    stored = _normalize(entry.get("fingerprint"))
    if stored:
        return stored
    return finding_fingerprint(entry)


def _sort_key(entry: Dict[str, Any]):
    severity = _normalize(entry.get("severity")).upper()
    title = _normalize(entry.get("title"))
    return (-_SEVERITY_RANK.get(severity, 0), title, _entry_fingerprint(entry))


def _sorted(entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(entries, key=_sort_key)


@dataclass
class BaselineDiff:
    """Result of comparing current findings to a baseline."""

    baseline_path: str = ""
    new: List[Dict[str, Any]] = field(default_factory=list)
    known: List[Dict[str, Any]] = field(default_factory=list)
    resolved: List[Dict[str, Any]] = field(default_factory=list)

    def summary(self) -> str:
        return (f"new={len(self.new)} known={len(self.known)} "
                f"resolved={len(self.resolved)}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline": self.baseline_path,
            "counts": {
                "new": len(self.new),
                "known": len(self.known),
                "resolved": len(self.resolved),
            },
            "new": list(self.new),
            "known": list(self.known),
            "resolved": list(self.resolved),
        }


def load_baseline(path: str) -> List[Dict[str, Any]]:
    """Load baseline entries from a JSON report or a bare JSON list.

    Raises :class:`BaselineError` (a ``ValueError``) with a readable message
    when the file is missing, not JSON, or does not contain a findings list.
    """
    if not path:
        raise BaselineError("No baseline file given.")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise BaselineError(f"Baseline file not found: {path}")
    except OSError as exc:
        raise BaselineError(f"Cannot read baseline {path}: {exc}")
    except ValueError as exc:  # json.JSONDecodeError is a ValueError
        raise BaselineError(f"Baseline {path} is not valid JSON: {exc}")

    if isinstance(data, dict):
        items = data.get("findings")
        if items is None:
            raise BaselineError(
                f"Baseline {path} has no 'findings' list "
                "(expected a JSON report or a JSON array).")
        if not isinstance(items, list):
            raise BaselineError(
                f"Baseline {path}: 'findings' must be a list, "
                f"not {type(items).__name__}.")
    elif isinstance(data, list):
        items = data
    else:
        raise BaselineError(
            f"Baseline {path} must be a JSON report object or an array, "
            f"not {type(data).__name__}.")

    return [dict(entry) for entry in items if isinstance(entry, dict)]


def compare(findings: Sequence[Any],
            baseline_items: Optional[Sequence[Any]]) -> BaselineDiff:
    """Split ``findings`` into new / known and report resolved baseline entries."""
    current = [_as_item(item) for item in findings]
    baseline = [dict(entry) for entry in (baseline_items or [])
                if isinstance(entry, dict)]

    baseline_fps = {_entry_fingerprint(entry) for entry in baseline}
    current_fps = {finding_fingerprint(item) for item in current}

    new = [item for item in current if finding_fingerprint(item) not in baseline_fps]
    known = [item for item in current if finding_fingerprint(item) in baseline_fps]

    resolved: List[Dict[str, Any]] = []
    seen = set()
    for entry in baseline:
        fingerprint = _entry_fingerprint(entry)
        if fingerprint in current_fps or fingerprint in seen:
            continue
        seen.add(fingerprint)
        resolved.append(entry)

    return BaselineDiff(new=_sorted(new), known=_sorted(known),
                        resolved=_sorted(resolved))
