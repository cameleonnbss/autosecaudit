"""Offline scan plan (dry run).

Answers, without sending a single packet, the questions an operator should ask
before a scan: what would run, under which gates, with what request budget.

Used by ``--dry-run``: the CLI builds the effective module map exactly as a
real scan would, then prints :func:`render_plan`. Nothing here touches the
network, the filesystem or the clock, so the output is deterministic and safe
to diff between releases.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from modules.registry import MODULE_INFO


# Modules that deserve a specific warning when enabled.
_MODULE_WARNINGS = {
    "http_smuggling": (
        "http_smuggling transmits ambiguous requests that can affect shared "
        "front ends (proxies, CDNs) — only run it against a lab or a target "
        "you can safely interrupt"),
    "exploit": (
        "exploit confirms HIGH/CRITICAL findings with safe PoCs; it is an "
        "extra pass that sends additional probes"),
    "race_condition": (
        "race_condition sends concurrent requests — confirm the target can "
        "tolerate a short burst"),
}


def _enabled_names(modules: Dict[str, bool]) -> List[str]:
    return sorted(name for name, on in (modules or {}).items() if on)


def build_plan(cfg: Any, modules: Dict[str, bool],
               record: Optional[Any] = None) -> Dict[str, Any]:
    """Describe the scan that *would* run. Pure function, no I/O.

    ``cfg`` is a :class:`config.ScanConfig`, ``modules`` the effective module
    map (already resolved for the mode and filtered by ``--only`` /
    ``--skip``), and ``record`` an optional authorization record. A record is
    reported as ``valid`` only when it is present and, if it exposes
    ``signature_valid()``/``expired()``, still valid.
    """
    enabled = _enabled_names(modules)
    skipped = sorted(name for name, on in (modules or {}).items() if not on)

    documented: List[Dict[str, str]] = []
    undocumented: List[str] = []
    for name in enabled:
        info = MODULE_INFO.get(name)
        if info is None:
            undocumented.append(name)
            continue
        documented.append({
            "name": name,
            "category": info.category,
            "safety": info.safety,
            "description": info.description,
        })
    documented.sort(key=lambda entry: (entry["category"], entry["name"]))

    intrusive = [entry["name"] for entry in documented
                 if entry["safety"] == "intrusive"]

    record_valid = record is not None
    if record_valid:
        check = getattr(record, "signature_valid", None)
        if callable(check):
            try:
                record_valid = bool(check())
            except Exception:  # pragma: no cover - defensive
                record_valid = False
        expired = getattr(record, "expired", None)
        if record_valid and callable(expired):
            try:
                record_valid = not bool(expired())
            except Exception:  # pragma: no cover - defensive
                record_valid = False

    gates = {
        "authorization_required": True,
        "authorization_state": "valid" if record_valid else "missing",
        "proof_required": bool(
            getattr(cfg, "require_ownership_proof", False)
            or getattr(cfg, "require_proof_of_control", False)),
        "aggressive": bool(
            getattr(cfg, "brute_force", False)
            or getattr(cfg, "destructive_tests", False)
            or getattr(cfg, "data_modification", False)),
        "max_requests": int(getattr(cfg, "max_requests", 0) or 0),
        "rate_limit": int(getattr(cfg, "rate_limit", 0) or 0),
        "timeout": int(getattr(cfg, "timeout", 0) or 0),
        "destructive_tests": bool(getattr(cfg, "destructive_tests", False)),
        "brute_force": bool(getattr(cfg, "brute_force", False)),
        "data_modification": bool(getattr(cfg, "data_modification", False)),
    }

    warnings: List[str] = []
    target = str(getattr(cfg, "target_url", "") or "").strip()
    if not target:
        warnings.append("no target configured — a real scan would prompt for one")
    if gates["max_requests"] == 0:
        warnings.append(
            "request budget is unlimited (max_requests = 0); use "
            "--max-requests to cap the total number of requests")
    if not gates["authorization_state"] == "valid":
        warnings.append(
            "no valid authorization record for this target — a real scan "
            "would refuse to start (see --authorize)")
    if gates["proof_required"]:
        warnings.append(
            "proof of ownership is required (DNS TXT or /.well-known token)")
    if intrusive and not gates["aggressive"]:
        warnings.append(
            "intrusive modules are enabled (" + ", ".join(intrusive) + "); "
            "they stay inert until --aggressive is passed")
    for name in enabled:
        note = _MODULE_WARNINGS.get(name)
        if note:
            warnings.append(f"{name}: {note}")

    return {
        "target": target,
        "mode": str(getattr(cfg, "mode", "") or ""),
        "enabled": len(enabled),
        "skipped": len(skipped),
        "modules": documented,
        "undocumented": undocumented,
        "intrusive": intrusive,
        "gates": gates,
        "warnings": warnings,
        "requests_estimate": {
            "kind": "ceiling",
            "value": ("unbounded" if gates["max_requests"] == 0
                      else gates["max_requests"]),
        },
    }


def render_plan(plan: Dict[str, Any]) -> str:
    """Render a plan as plain, deterministic text (no ANSI, no dependencies)."""
    gates = plan.get("gates", {}) or {}
    lines = [
        "AutoSecAudit scan plan (dry run)",
        "================================",
        f"Target : {plan.get('target') or '(none)'}",
        f"Mode   : {plan.get('mode') or '(none)'}",
        f"Modules: {plan.get('enabled', 0)} enabled, "
        f"{plan.get('skipped', 0)} skipped",
        "",
        "Gates",
        f"  authorization record : required ({gates.get('authorization_state')})",
        f"  ownership proof      : "
        f"{'required' if gates.get('proof_required') else 'not required'}",
        f"  aggressive opt-in    : {'yes' if gates.get('aggressive') else 'no'}",
        f"  request budget       : "
        + ("unlimited" if not gates.get("max_requests")
           else f"{gates.get('max_requests')} requests (ceiling)"),
        f"  rate limit           : {gates.get('rate_limit')} req/s",
        f"  timeout              : {gates.get('timeout')} s",
        f"  destructive tests    : "
        f"{'yes' if gates.get('destructive_tests') else 'no'}",
        f"  brute force          : "
        f"{'yes' if gates.get('brute_force') else 'no'}",
        "",
        "Modules",
    ]

    current = None
    for entry in plan.get("modules", []) or []:
        if entry["category"] != current:
            current = entry["category"]
            lines.append(f"  [{current}]")
        lines.append(
            f"    {entry['name']:<20}{entry['safety']:<10}{entry['description']}")

    undocumented = plan.get("undocumented") or []
    if undocumented:
        lines.append("  [undocumented]")
        for name in undocumented:
            lines.append(f"    {name:<20}(no description in modules/registry.py)")

    warnings = plan.get("warnings") or []
    lines.append("")
    lines.append("Warnings" if warnings else "Warnings: none")
    for warning in warnings:
        lines.append(f"  ! {warning}")

    lines.append("")
    lines.append("No request was sent (dry run).")
    return "\n".join(lines) + "\n"
