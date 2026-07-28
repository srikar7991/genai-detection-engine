"""Multi-SIEM detection rule generation from attack log deltas."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence
from uuid import uuid4

import yaml

from ai_engine import AIBrain, AIEngineError
from mitre_mapper import (
    map_attack_to_mitre,
    normalize_attack_type,
    techniques_to_sigma_tags,
)

logger = logging.getLogger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class RuleGeneratorError(Exception):
    """Base exception for rule generation failures."""


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y/%m/%d")


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", value.strip()).strip("_").lower()
    return slug[:80] or "detection"


def _coerce_delta_lines(log_delta: Sequence[Any] | Mapping[str, Any] | str) -> list[str]:
    if isinstance(log_delta, Mapping):
        lines = log_delta.get("delta_lines") or log_delta.get("lines") or []
        return [str(x).strip() for x in lines if str(x).strip()]
    if isinstance(log_delta, str):
        return [log_delta.strip()] if log_delta.strip() else []
    return [str(x).strip() for x in log_delta if str(x).strip()]


def _extract_iocs(
    log_delta: Sequence[Any] | Mapping[str, Any],
    attack_metadata: Mapping[str, Any],
) -> dict[str, list[str]]:
    """Merge IoCs from delta dict / metadata / line heuristics."""
    iocs: dict[str, list[str]] = {
        "uris": [],
        "status_codes": [],
        "process_calls": [],
        "keywords": [],
    }

    if isinstance(log_delta, Mapping):
        nested = log_delta.get("iocs") or {}
        if isinstance(nested, Mapping):
            for key in ("uris", "status_codes", "process_calls"):
                vals = nested.get(key) or []
                iocs[key] = [str(v) for v in vals]

    meta_iocs = attack_metadata.get("iocs") or {}
    if isinstance(meta_iocs, Mapping):
        for key in ("uris", "status_codes", "process_calls", "keywords"):
            for v in meta_iocs.get(key) or []:
                if str(v) not in iocs[key]:
                    iocs[key].append(str(v))

    lines = _coerce_delta_lines(log_delta)
    for line in lines:
        for m in re.finditer(r"(?:GET|POST|PUT|DELETE)\s+(\S+)", line, re.I):
            if m.group(1) not in iocs["uris"]:
                iocs["uris"].append(m.group(1))
        for m in re.finditer(r"\b([45]\d{2})\b", line):
            if m.group(1) not in iocs["status_codes"]:
                iocs["status_codes"].append(m.group(1))

    # High-signal payload fragments for detection selections.
    keyword_patterns = (
        r"union\s+select",
        r"/etc/passwd",
        r"\.\./\.\./",
        r";id",
        r"\|whoami",
        r"\$\(.*\)",
        r"information_schema",
        r"/proc/self",
    )
    blob = "\n".join(lines).lower()
    for pat in keyword_patterns:
        if re.search(pat, blob, re.I):
            # Store a stable token rather than the regex itself.
            token = re.sub(r"\\s\+", " ", pat)
            token = token.replace(r"\.\./\.\./", "../").replace(r"\$\(.*\)", "$(")
            if token not in iocs["keywords"]:
                iocs["keywords"].append(token)

    return iocs


def _selection_strings(iocs: Mapping[str, list[str]], max_items: int = 8) -> list[str]:
    """Build a prioritized list of detection keywords/URI fragments."""
    selections: list[str] = []
    for uri in iocs.get("uris", [])[:max_items]:
        # Prefer path + query fragments that look anomalous.
        if any(x in uri.lower() for x in ("'", "union", "../", ";", "|", "passwd", "whoami")):
            selections.append(uri)
        elif len(selections) < 3:
            selections.append(uri)
    for kw in iocs.get("keywords", [])[:max_items]:
        if kw not in selections:
            selections.append(kw)
    # Fallback generics if telemetry was sparse.
    if not selections:
        selections = ["union select", "../", ";id", "/etc/passwd"]
    return selections[:max_items]


def _build_sigma(
    *,
    cve_id: str,
    title: str,
    description: str,
    techniques: Sequence[dict[str, Any]],
    selections: Sequence[str],
    attack_type: str,
) -> str:
    tags = techniques_to_sigma_tags(techniques)
    if cve_id:
        tags.append(f"cve.{cve_id.lower().replace('-', '.')}")

    # Prefer cs-uri-query / message fields commonly mapped from web access logs.
    detection: dict[str, Any] = {
        "selection_web": {
            "cs-uri-query|contains": list(selections[:4]),
        },
        "selection_msg": {
            "message|contains": list(selections[:4]),
        },
        "condition": "selection_web or selection_msg",
    }

    rule: dict[str, Any] = {
        "title": title,
        "id": str(uuid4()),
        "status": "experimental",
        "description": description,
        "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"] if cve_id else [],
        "author": "genai-detection-engine",
        "date": _utc_stamp(),
        "tags": tags,
        "logsource": {
            "category": "webserver",
            "product": "nginx",
        },
        "detection": detection,
        "falsepositives": [
            "Authorized vulnerability scanners in a controlled lab",
            "Application self-tests containing probe strings",
        ],
        "level": "high",
        "fields": ["cs-method", "cs-uri-query", "cs-uri-stem", "c-ip", "sc-status"],
        "mitre_techniques": [
            {"id": t.get("t_id"), "name": t.get("name"), "tactic": t.get("tactic")}
            for t in techniques
        ],
        "attack_type": attack_type,
    }
    # Remove empty references for cleaner YAML.
    if not rule["references"]:
        del rule["references"]

    dumped = yaml.safe_dump(rule, sort_keys=False, default_flow_style=False, allow_unicode=True)
    return dumped.strip() + "\n"


def _build_yaral(
    *,
    cve_id: str,
    rule_name: str,
    description: str,
    techniques: Sequence[dict[str, Any]],
    selections: Sequence[str],
) -> str:
    """Google SecOps YARA-L 2.0 style rule mapping to UDM fields."""
    tid_list = ", ".join(t.get("t_id", "") for t in techniques)
    # Escape quotes in selection strings for YARA-L string literals.
    events_conditions: list[str] = []
    for idx, sel in enumerate(selections[:5]):
        lit = sel.replace("\\", "\\\\").replace('"', '\\"')
        events_conditions.append(
            f'    (\n'
            f'      $e.metadata.event_type = "NETWORK_HTTP" and\n'
            f'      (\n'
            f'        $e.network.http.parsed_user_agent.raw_user_agent = /.*/ and\n'
            f'        (\n'
            f'          re.regex($e.target.url, "(?i).*{re.escape(sel)}.*") or\n'
            f'          re.regex($e.target.file.full_path, "(?i).*{re.escape(sel)}.*") or\n'
            f'          strings.contain($e.network.http.user_agent, "{lit}")\n'
            f'        )\n'
            f'      )\n'
            f'    ) // sel_{idx}'
        )

    if not events_conditions:
        events_conditions = [
            '    ($e.metadata.event_type = "NETWORK_HTTP" and '
            're.regex($e.target.url, "(?i).*(union\\\\s+select|/etc/passwd|\\\\.\\\\./).*"))'
        ]

    joined = "\n    or\n".join(events_conditions)
    tech_meta = "; ".join(
        f"{t.get('t_id')} ({t.get('tactic')})" for t in techniques
    )
    cve_meta = cve_id or "N/A"

    return f'''rule {rule_name} {{
  meta:
    author = "genai-detection-engine"
    description = "{description.replace(chr(34), "'")}"
    severity = "HIGH"
    cve = "{cve_meta}"
    mitre_techniques = "{tech_meta}"
    technique_ids = "{tid_list}"
    reference = "https://nvd.nist.gov/vuln/detail/{cve_meta}"

  events:
{joined}

  match:
    $e.principal.ip over 5m

  outcome:
    $risk_score = 70
    $mitre_tactic = "{techniques[0].get('tactic', 'initial-access') if techniques else 'initial-access'}"
    $mitre_technique = "{techniques[0].get('t_id', 'T1190') if techniques else 'T1190'}"
    $cve_id = "{cve_meta}"

  condition:
    $e
}}
'''


def _build_spl(
    *,
    cve_id: str,
    title: str,
    techniques: Sequence[dict[str, Any]],
    selections: Sequence[str],
) -> str:
    """Splunk SPL detection query (web access / message fields)."""
    ors = " OR ".join(f'"{s}"' for s in selections[:6])
    tids = " ".join(t.get("t_id", "") for t in techniques)
    return f'''index=* sourcetype=access_combined OR sourcetype=nginx:plus:access OR source="*access*.log"
| search {ors}
| eval cve_id="{cve_id or "unknown"}", mitre_techniques="{tids}", detection_title="{title}"
| stats count values(clientip) AS src_ip values(uri_path) AS uri_path values(uri_query) AS uri_query
        values(status) AS status values(useragent) AS user_agent
        by host, _time
| where count >= 1
| sort - _time
'''


def _build_kql(
    *,
    cve_id: str,
    title: str,
    techniques: Sequence[dict[str, Any]],
    selections: Sequence[str],
) -> str:
    """Microsoft Sentinel KQL (CommonSecurityLog / W3CIISLog style)."""
    # has_any is clean for keyword hunting across RequestURL / Message.
    escaped = ", ".join('"' + s.replace('"', '\\"') + '"' for s in selections[:8])
    tids = ", ".join(t.get("t_id", "") for t in techniques)
    tactics = ", ".join(sorted({str(t.get("tactic", "")) for t in techniques}))
    return f'''// {title}
// CVE: {cve_id or "N/A"} | MITRE: {tids}
let lookback = 24h;
let probeTokens = dynamic([{escaped}]);
union isfuzzy=true
    (
        W3CIISLog
        | where TimeGenerated >= ago(lookback)
        | extend MatchField = strcat(csUriStem, "?", csUriQuery)
        | where MatchField has_any (probeTokens)
        | project TimeGenerated, Computer, cIP, csMethod, csUriStem, csUriQuery, scStatus, csUserAgent
    ),
    (
        CommonSecurityLog
        | where TimeGenerated >= ago(lookback)
        | where RequestURL has_any (probeTokens) or Message has_any (probeTokens)
        | project TimeGenerated, Computer = DeviceName, cIP = SourceIP, csMethod = RequestMethod,
                  csUriStem = RequestURL, scStatus = ResultCode, csUserAgent = RequestClientApplication
    ),
    (
        AppServiceHTTPLogs
        | where TimeGenerated >= ago(lookback)
        | extend MatchField = strcat(CsUriStem, "?", CsUriQuery)
        | where MatchField has_any (probeTokens)
        | project TimeGenerated, Computer = tostring(ColumnIfExists("Computer", "")), cIP = CIp,
                  csMethod = CsMethod, csUriStem = CsUriStem, csUriQuery = CsUriQuery,
                  scStatus = ScStatus, csUserAgent = UserAgent
    )
| extend CVE = "{cve_id or "unknown"}",
         MitreTechniques = "{tids}",
         MitreTactics = "{tactics}",
         DetectionTitle = "{title}"
| summarize HitCount = count(), URIs = make_set(csUriStem, 20), Statuses = make_set(scStatus, 10)
    by bin(TimeGenerated, 5m), Computer, cIP, CVE, MitreTechniques, DetectionTitle
| where HitCount >= 1
| order by TimeGenerated desc
'''


def _optional_ai_enrichment(
    brain: Optional[AIBrain],
    *,
    cve_id: str,
    attack_type: str,
    techniques: Sequence[dict[str, Any]],
    log_sample: Sequence[str],
) -> Optional[str]:
    """Ask AIBrain for a short analyst description; ignore failures."""
    if brain is None:
        return None
    sample = "\n".join(log_sample[:15])
    tech_json = json.dumps(list(techniques), indent=2)
    system = (
        "You are a detection engineer. Return 1-3 concise sentences describing "
        "what this detection covers. No markdown, no rules code."
    )
    user = (
        f"CVE: {cve_id}\nAttack type: {attack_type}\n"
        f"MITRE techniques:\n{tech_json}\n"
        f"Log delta sample:\n{sample}\n"
    )
    try:
        return brain.query(system, user)
    except AIEngineError as exc:
        logger.warning("AI enrichment skipped: %s", exc)
        return None


def generate_multi_siem_rules(
    cve_id: str,
    log_delta: list | Sequence[Any] | Mapping[str, Any],
    attack_metadata: dict,
    *,
    brain: Optional[AIBrain] = None,
) -> dict:
    """
    Generate Sigma, YARA-L 2.0, Splunk SPL, and Sentinel KQL detections.

    Analyzes the isolated log delta and metadata, tags MITRE ATT&CK techniques
    via ``mitre_mapper.map_attack_to_mitre``, then emits four SIEM syntaxes.

    Args:
        cve_id: CVE identifier (e.g. ``CVE-2024-1234``). Empty string allowed.
        log_delta: Attack-only log lines or a ``calculate_log_delta`` result dict.
        attack_metadata: Context such as ``attack_type``, ``target``, ``mode``,
            optional ``iocs``, and optional ``title``.
        brain: Optional ``AIBrain`` for analyst description enrichment.

    Returns:
        ``{"sigma": str, "yaral": str, "spl": str, "kql": str}`` plus metadata
        keys ``mitre``, ``cve_id``, and ``title`` for downstream mining.
    """
    if attack_metadata is None:
        raise ValueError("attack_metadata must be a dict")

    cve_clean = (cve_id or "").strip().upper()
    if cve_clean and not CVE_RE.match(cve_clean):
        logger.warning("cve_id %r does not look like CVE-YYYY-NNNNN", cve_id)

    attack_type = str(
        attack_metadata.get("attack_type")
        or attack_metadata.get("type")
        or attack_metadata.get("mode_name")
        or "Web Exploit"
    )
    techniques = map_attack_to_mitre(attack_type, log_delta)  # type: ignore[arg-type]
    iocs = _extract_iocs(log_delta, attack_metadata)
    selections = _selection_strings(iocs)
    lines = _coerce_delta_lines(log_delta)

    title = str(
        attack_metadata.get("title")
        or f"Suspicious {attack_type} patterns"
        + (f" ({cve_clean})" if cve_clean else "")
    )
    rule_name = "detect_" + _slug(cve_clean or normalize_attack_type(attack_type))

    ai_blurb = _optional_ai_enrichment(
        brain,
        cve_id=cve_clean,
        attack_type=attack_type,
        techniques=techniques,
        log_sample=lines,
    )
    description = ai_blurb or (
        f"Detects indicators associated with {attack_type} "
        f"mapped to {', '.join(t['t_id'] for t in techniques)}. "
        f"Derived from isolated attack log delta"
        f"{' for ' + cve_clean if cve_clean else ''}."
    )

    sigma = _build_sigma(
        cve_id=cve_clean,
        title=title,
        description=description,
        techniques=techniques,
        selections=selections,
        attack_type=attack_type,
    )
    yaral = _build_yaral(
        cve_id=cve_clean,
        rule_name=rule_name,
        description=description,
        techniques=techniques,
        selections=selections,
    )
    spl = _build_spl(
        cve_id=cve_clean,
        title=title,
        techniques=techniques,
        selections=selections,
    )
    kql = _build_kql(
        cve_id=cve_clean,
        title=title,
        techniques=techniques,
        selections=selections,
    )

    return {
        "sigma": sigma,
        "yaral": yaral,
        "spl": spl,
        "kql": kql,
        "mitre": techniques,
        "cve_id": cve_clean,
        "title": title,
        "attack_type": attack_type,
        "selections": selections,
    }


class RuleGenerator:
    """
    Convenience wrapper that binds an ``AIBrain`` for multi-SIEM generation.
    """

    def __init__(self, brain: Optional[AIBrain] = None) -> None:
        self.brain = brain

    def generate_multi_siem_rules(
        self,
        cve_id: str,
        log_delta: list | Sequence[Any] | Mapping[str, Any],
        attack_metadata: dict,
    ) -> dict:
        """See module-level ``generate_multi_siem_rules``."""
        return generate_multi_siem_rules(
            cve_id,
            log_delta,
            attack_metadata,
            brain=self.brain,
        )
