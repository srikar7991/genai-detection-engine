"""MITRE ATT&CK mapping for observed lab attack telemetry."""

from __future__ import annotations

import re
from typing import Any, Iterable, Sequence, TypedDict


class MitreTechnique(TypedDict):
    """Structured MITRE ATT&CK technique reference."""

    t_id: str
    name: str
    tactic: str


# Canonical catalog: attack vector label -> technique(s).
# Labels are matched case-insensitively; aliases normalize to a key.
_ATTACK_CATALOG: dict[str, list[MitreTechnique]] = {
    "web_exploit": [
        {
            "t_id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "initial-access",
        },
        {
            "t_id": "T1505.003",
            "name": "Server Software Component: Web Shell",
            "tactic": "persistence",
        },
    ],
    "sql_injection": [
        {
            "t_id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "initial-access",
        },
        {
            "t_id": "T1059.007",
            "name": "Command and Scripting Interpreter: JavaScript",
            "tactic": "execution",
        },
    ],
    "command_injection": [
        {
            "t_id": "T1059.004",
            "name": "Command and Scripting Interpreter: Unix Shell",
            "tactic": "execution",
        },
        {
            "t_id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "initial-access",
        },
    ],
    "lfi": [
        {
            "t_id": "T1083",
            "name": "File and Directory Discovery",
            "tactic": "discovery",
        },
        {
            "t_id": "T1005",
            "name": "Data from Local System",
            "tactic": "collection",
        },
    ],
    "rfi": [
        {
            "t_id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "initial-access",
        },
        {
            "t_id": "T1105",
            "name": "Ingress Tool Transfer",
            "tactic": "command-and-control",
        },
    ],
    "suid_escalation": [
        {
            "t_id": "T1068",
            "name": "Exploitation for Privilege Escalation",
            "tactic": "privilege-escalation",
        },
        {
            "t_id": "T1548.001",
            "name": "Abuse Elevation Control Mechanism: Setuid and Setgid",
            "tactic": "privilege-escalation",
        },
    ],
    "privilege_escalation": [
        {
            "t_id": "T1068",
            "name": "Exploitation for Privilege Escalation",
            "tactic": "privilege-escalation",
        },
    ],
    "xss": [
        {
            "t_id": "T1059.007",
            "name": "Command and Scripting Interpreter: JavaScript",
            "tactic": "execution",
        },
        {
            "t_id": "T1185",
            "name": "Browser Session Hijacking",
            "tactic": "collection",
        },
    ],
    "ssrf": [
        {
            "t_id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "initial-access",
        },
        {
            "t_id": "T1090",
            "name": "Proxy",
            "tactic": "command-and-control",
        },
    ],
    "path_traversal": [
        {
            "t_id": "T1083",
            "name": "File and Directory Discovery",
            "tactic": "discovery",
        },
    ],
    "credential_access": [
        {
            "t_id": "T1003",
            "name": "OS Credential Dumping",
            "tactic": "credential-access",
        },
    ],
    "lateral_movement": [
        {
            "t_id": "T1021",
            "name": "Remote Services",
            "tactic": "lateral-movement",
        },
    ],
    "recon": [
        {
            "t_id": "T1595",
            "name": "Active Scanning",
            "tactic": "reconnaissance",
        },
        {
            "t_id": "T1046",
            "name": "Network Service Discovery",
            "tactic": "discovery",
        },
    ],
}

_ALIASES: dict[str, str] = {
    "web exploit": "web_exploit",
    "web_exploit": "web_exploit",
    "web-exploit": "web_exploit",
    "exploit public-facing application": "web_exploit",
    "sqli": "sql_injection",
    "sql injection": "sql_injection",
    "sql_injection": "sql_injection",
    "command injection": "command_injection",
    "command_injection": "command_injection",
    "cmdi": "command_injection",
    "os command injection": "command_injection",
    "lfi": "lfi",
    "local file inclusion": "lfi",
    "rfi": "rfi",
    "remote file inclusion": "rfi",
    "suid escalation": "suid_escalation",
    "suid_escalation": "suid_escalation",
    "setuid": "suid_escalation",
    "privilege escalation": "privilege_escalation",
    "privesc": "privilege_escalation",
    "xss": "xss",
    "cross site scripting": "xss",
    "ssrf": "ssrf",
    "path traversal": "path_traversal",
    "directory traversal": "path_traversal",
    "credential access": "credential_access",
    "lateral movement": "lateral_movement",
    "recon": "recon",
    "reconnaissance": "recon",
}

_LOG_HINTS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"union\s+select|or\s+['\"]?\d['\"]?\s*=\s*['\"]?\d|information_schema",
            re.I,
        ),
        "sql_injection",
    ),
    (
        re.compile(r";\s*(?:id|whoami|uname)|\|\s*(?:id|whoami)|`id`|\$\(.*whoami", re.I),
        "command_injection",
    ),
    (
        re.compile(r"\.\./|/etc/passwd|/proc/self|boot\.ini", re.I),
        "lfi",
    ),
    (
        re.compile(r"\bsuid\b|setuid|chmod\s+[0-7]*[4-7][0-7]{2}", re.I),
        "suid_escalation",
    ),
    (
        re.compile(r"<script|onerror\s*=|javascript:", re.I),
        "xss",
    ),
    (
        re.compile(r"169\.254\.169\.254|metadata\.google|ssrf", re.I),
        "ssrf",
    ),
    (
        re.compile(r"\b(?:nmap|masscan|nikto|dirb|gobuster)\b", re.I),
        "recon",
    ),
]


def normalize_attack_type(attack_type: str) -> str:
    """Normalize a free-form attack label to a catalog key."""
    key = re.sub(r"[\s\-]+", " ", attack_type.strip().lower())
    key = key.replace("_", " ") if key in {a.replace("_", " ") for a in _ALIASES} else key
    # Direct alias lookup (spaces and underscores).
    if key in _ALIASES:
        return _ALIASES[key]
    underscored = key.replace(" ", "_")
    if underscored in _ALIASES:
        return _ALIASES[underscored]
    if underscored in _ATTACK_CATALOG:
        return underscored
    # Fuzzy: substring match against alias keys.
    for alias, canonical in _ALIASES.items():
        if alias in key or key in alias:
            return canonical
    return "web_exploit"


def _dedupe_techniques(techniques: Iterable[MitreTechnique]) -> list[MitreTechnique]:
    seen: set[str] = set()
    out: list[MitreTechnique] = []
    for tech in techniques:
        tid = tech["t_id"]
        if tid in seen:
            continue
        seen.add(tid)
        out.append(
            {
                "t_id": tech["t_id"],
                "name": tech["name"],
                "tactic": tech["tactic"],
            }
        )
    return out


def _infer_from_logs(log_delta: Sequence[Any]) -> list[str]:
    """Infer attack catalog keys from log delta line content."""
    lines = _coerce_log_lines(log_delta)
    found: list[str] = []
    blob = "\n".join(lines)
    for pattern, key in _LOG_HINTS:
        if pattern.search(blob) and key not in found:
            found.append(key)
    return found


def _coerce_log_lines(log_delta: Sequence[Any] | dict[str, Any] | str) -> list[str]:
    """Accept raw lines, a ``calculate_log_delta`` dict, or a single string."""
    if isinstance(log_delta, dict):
        lines = log_delta.get("delta_lines") or log_delta.get("lines") or []
        return [str(x) for x in lines]
    if isinstance(log_delta, str):
        return [log_delta] if log_delta.strip() else []
    return [str(x) for x in log_delta if str(x).strip()]


def map_attack_to_mitre(
    attack_type: str,
    log_delta: list | Sequence[Any] | dict[str, Any],
) -> list[dict]:
    """
    Map an observed attack vector (plus log delta) to MITRE ATT&CK techniques.

    Combines explicit ``attack_type`` mapping with content-based inference from
    ``log_delta`` (e.g. SQLi / CMDi / LFI / SUID patterns).

    Args:
        attack_type: Human or machine label such as ``Web Exploit``,
            ``Command Injection``, or ``SUID Escalation``.
        log_delta: Isolated attack log lines, or a delta dict from
            ``log_collector.calculate_log_delta``.

    Returns:
        List of dicts with keys ``t_id``, ``name``, and ``tactic``.
        Example::

            [{"t_id": "T1190", "name": "Exploit Public-Facing Application",
              "tactic": "initial-access"}]
    """
    if not attack_type or not str(attack_type).strip():
        raise ValueError("attack_type must be a non-empty string")

    canonical = normalize_attack_type(str(attack_type))
    techniques: list[MitreTechnique] = list(_ATTACK_CATALOG.get(canonical, []))

    for inferred in _infer_from_logs(log_delta):  # type: ignore[arg-type]
        techniques.extend(_ATTACK_CATALOG.get(inferred, []))

    # If nothing matched catalog + logs, still return a conservative web exploit tag.
    if not techniques:
        techniques = list(_ATTACK_CATALOG["web_exploit"])

    return _dedupe_techniques(techniques)  # type: ignore[return-value]


def techniques_to_sigma_tags(techniques: Sequence[dict[str, Any]]) -> list[str]:
    """Convert technique dicts to Sigma-style ``attack.*`` tags."""
    tags: list[str] = []
    for tech in techniques:
        tactic = str(tech.get("tactic", "execution")).replace("_", "-")
        tid = str(tech.get("t_id", "")).lower().replace(".", ".")
        if tactic:
            tags.append(f"attack.{tactic}")
        if tid:
            # Sigma convention: attack.t1190 / attack.t1059.004
            tags.append(f"attack.{tid.lower()}")
    # Dedupe preserving order
    seen: set[str] = set()
    ordered: list[str] = []
    for tag in tags:
        if tag not in seen:
            seen.add(tag)
            ordered.append(tag)
    return ordered
