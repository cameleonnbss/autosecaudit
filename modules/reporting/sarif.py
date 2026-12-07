"""SARIF 2.1.0 export for AutoSecAudit findings.

SARIF (Static Analysis Results Interchange Format) is what GitHub Code
Scanning, GitLab and most CI security dashboards ingest. This module turns
:class:`~modules.reporting.models.Finding` objects into a single, deterministic
SARIF log: one rule per distinct finding title, one result per finding, and a
stable ``partialFingerprints`` entry so a dashboard can track a finding across
scans instead of reporting it as new every time.

The exporter is pure: no I/O, no network, no dependency outside the standard
library. ``build_sarif`` returns a JSON-serializable ``dict``.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .models import Finding, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "AutoSecAudit"
INFORMATION_URI = "https://github.com/cameleonnbss/autosecaudit"
FINGERPRINT_KEY = "autosecauditFinding/v1"

# SARIF result levels: only error / warning / note are valid.
_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_URI_SAFE = ":/?#[]@!$&'()*+,;=%"


def _slug(value: str, limit: int = 80) -> str:
    """Lowercase ASCII slug usable inside a SARIF rule id."""
    text = _SLUG_RE.sub("-", (value or "").strip().lower()).strip("-")
    return text[:limit] or "unnamed"


def rule_id_for(finding: Finding) -> str:
    """Stable rule id: ``<module>/<slug of title>``.

    Examples: ``headers/missing-content-security-policy``,
    ``injection/reflected-xss``.
    """
    module = _slug(finding.module) if finding.module else "general"
    return f"{module}/{_slug(finding.title)}"


def finding_fingerprint(finding: Finding) -> str:
    """Stable 32-hex fingerprint of (title, endpoint, parameter, module)."""
    payload = "\x1f".join([
        (finding.title or "").strip(),
        (finding.endpoint or "").strip(),
        (finding.parameter or "").strip(),
        (finding.module or "").strip(),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _artifact_uri(finding: Finding, target: str) -> str:
    """URI of the affected location, encoding spaces and unsafe characters."""
    raw = (finding.endpoint or target or "").strip()
    return quote(raw, safe=_URI_SAFE)


def _message(finding: Finding) -> str:
    parts = [(finding.title or "").strip()]
    if finding.description:
        parts.append(finding.description.strip())
    if finding.recommendation:
        parts.append(f"Recommendation: {finding.recommendation.strip()}")
    return " ".join(p for p in parts if p)


def _rule(finding: Finding) -> Dict[str, Any]:
    rule: Dict[str, Any] = {
        "id": rule_id_for(finding),
        "name": (finding.title or "Unnamed finding")[:120],
        "shortDescription": {"text": (finding.title or "Unnamed finding")[:200]},
        "fullDescription": {
            "text": (finding.description or finding.title or "No description")[:1000],
        },
        "properties": {
            "module": finding.module or "general",
            "severity": finding.severity.value,
            "tags": ["security", (finding.module or "general")],
        },
    }
    if finding.references:
        rule["helpUri"] = finding.references[0]
    if finding.cwe:
        rule["properties"]["cwe"] = finding.cwe
    if finding.cvss is not None:
        rule["properties"]["cvss"] = finding.cvss
    return rule


def _result(finding: Finding, target: str, rule_index: List[str]) -> Dict[str, Any]:
    rule_id = rule_id_for(finding)
    properties: Dict[str, Any] = {
        "confidence": finding.confidence,
        "module": finding.module or "general",
        "validation_status": finding.status,
        "potential": bool(finding.potential),
        "severity": finding.severity.value,
    }
    if finding.endpoint:
        properties["endpoint"] = finding.endpoint
    if finding.parameter:
        properties["parameter"] = finding.parameter
    if finding.cwe:
        properties["cwe"] = finding.cwe
    if finding.cvss is not None:
        properties["cvss"] = finding.cvss

    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index.index(rule_id),
        "level": _LEVELS.get(finding.severity, "note"),
        "message": {"text": _message(finding)},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _artifact_uri(finding, target)},
                "region": {"startLine": 1},
            },
        }],
        "partialFingerprints": {FINGERPRINT_KEY: finding_fingerprint(finding)},
        "properties": properties,
    }


def _authorization_properties(
        authorization: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Only echo authorization facts the caller actually supplied."""
    if not authorization:
        return {}
    out: Dict[str, Any] = {}
    for key in ("operator", "engagement", "fingerprint"):
        value = authorization.get(key)
        if value:
            out[key] = value
    return out


def build_sarif(target: str, findings: List[Finding], *,
                tool_version: str = "2.0",
                authorization: Optional[Dict[str, Any]] = None,
                run_started_at: str = "") -> Dict[str, Any]:
    """Return a JSON-serializable SARIF 2.1.0 log for ``findings``.

    Output is deterministic: rules and results are sorted, so the same
    findings always produce the same log (safe to diff in CI).
    """
    items = list(findings or [])

    # One rule per distinct rule id, keeping the first finding's metadata.
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    for finding in sorted(items, key=lambda f: (rule_id_for(f), finding_fingerprint(f))):
        rid = rule_id_for(finding)
        rules_by_id.setdefault(rid, _rule(finding))

    rule_ids = sorted(rules_by_id)
    rules = [rules_by_id[rid] for rid in rule_ids]

    results = [
        _result(finding, target, rule_ids)
        for finding in sorted(
            items,
            key=lambda f: (-f.severity.weight, rule_id_for(f),
                           _artifact_uri(f, target), finding_fingerprint(f)),
        )
    ]

    driver: Dict[str, Any] = {
        "name": TOOL_NAME,
        "informationUri": INFORMATION_URI,
        "version": tool_version or "2.0",
        "rules": rules,
    }

    invocation: Dict[str, Any] = {"executionSuccessful": True}
    if run_started_at:
        invocation["startTimeUtc"] = run_started_at
    auth_props = _authorization_properties(authorization)
    if auth_props:
        invocation["properties"] = {"authorization": auth_props}

    run: Dict[str, Any] = {
        "tool": {"driver": driver},
        "invocations": [invocation],
        "results": results,
        "properties": {
            "target": target or "",
            "resultCount": len(results),
        },
    }

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
