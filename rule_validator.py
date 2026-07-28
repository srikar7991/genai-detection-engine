"""Local Sigma rule validation against captured attack log deltas."""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Optional, Sequence

import yaml

logger = logging.getLogger(__name__)

DEFAULT_LOG_PATH = "./output/test_run.log"

# Optional pySigma imports — degraded gracefully when backends are missing.
_PYSIGMA_AVAILABLE = False
_PYSIGMA_IMPORT_ERROR: Optional[str] = None
try:
    from sigma.exceptions import SigmaError  # type: ignore
    from sigma.rule import SigmaRule  # type: ignore

    _PYSIGMA_AVAILABLE = True
except Exception as exc:  # pragma: no cover - environment-specific
    SigmaError = Exception  # type: ignore[misc, assignment]
    SigmaRule = None  # type: ignore[assignment, misc]
    _PYSIGMA_IMPORT_ERROR = str(exc)
    logger.warning("pySigma unavailable; using fallback validator: %s", exc)


class RuleValidatorError(Exception):
    """Base exception for rule validation failures."""


MappingLike = dict[str, Any]


def _read_log_lines(log_file_path: str) -> list[str]:
    """Read non-empty lines from a log file."""
    path = Path(log_file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_file_path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    return [ln.rstrip("\r") for ln in text.splitlines() if ln.strip()]


def _parse_sigma_yaml(sigma_yaml_str: str) -> dict[str, Any]:
    """Parse Sigma YAML into a dict; raise on empty/invalid documents."""
    if not sigma_yaml_str or not str(sigma_yaml_str).strip():
        raise ValueError("sigma_yaml_str must be a non-empty YAML string")
    try:
        doc = yaml.safe_load(sigma_yaml_str)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("Sigma rule YAML must deserialize to a mapping/object")
    return doc


def _validate_sigma_structure(rule: MappingLike) -> tuple[bool, Optional[str]]:
    """Lightweight structural checks when pySigma cannot be used."""
    required = ("title", "logsource", "detection")
    missing = [k for k in required if k not in rule]
    if missing:
        return False, f"Missing required Sigma fields: {', '.join(missing)}"
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return False, "detection section must be a mapping"
    if "condition" not in detection:
        return False, "detection.condition is required"
    return True, None


def _normalize_field_spec(key: str) -> tuple[str, list[str]]:
    """
    Split a Sigma field specifier into name + modifiers.

    Example: ``cs-uri-query|contains|all`` -> (``cs-uri-query``, [``contains``, ``all``]).
    """
    parts = [p for p in str(key).split("|") if p]
    if not parts:
        return "", []
    return parts[0], [p.lower() for p in parts[1:]]


def _values_as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _match_modifier(haystack: str, needle: Any, modifiers: Sequence[str]) -> bool:
    """Apply Sigma-like string modifiers against a raw log line."""
    text = haystack
    pattern = str(needle)

    mods = {m.lower() for m in modifiers}
    # Case folding
    if "re" not in mods:
        if "cased" not in mods:
            text = text.lower()
            pattern = pattern.lower()

    if "re" in mods:
        flags = 0 if "cased" in mods else re.IGNORECASE
        try:
            return re.search(str(needle), haystack, flags) is not None
        except re.error:
            return False

    if "startswith" in mods:
        return text.startswith(pattern)
    if "endswith" in mods:
        return text.endswith(pattern)
    if "contains" in mods or not mods or mods <= {"all", "windash", "cidr"}:
        # Default / contains: substring match on the whole line (no field map).
        return pattern in text
    # Unknown modifiers — treat as contains for local lab evaluation.
    return pattern in text


def _selection_matches_line(selection: Any, line: str) -> bool:
    """
    Evaluate one Sigma selection block against a single log line.

    Field names are ignored for local docker/access log text; values and
    modifiers drive matching. ``|all`` requires every value to match.
    """
    if not isinstance(selection, dict):
        # Bare list/string selection (rare) — any-value contains.
        return any(
            _match_modifier(line, v, ["contains"]) for v in _values_as_list(selection)
        )

    field_results: list[bool] = []
    for field_spec, raw_value in selection.items():
        _, modifiers = _normalize_field_spec(field_spec)
        values = _values_as_list(raw_value)
        if not values:
            field_results.append(False)
            continue
        require_all = "all" in modifiers
        hits = [_match_modifier(line, v, modifiers) for v in values]
        field_results.append(all(hits) if require_all else any(hits))

    # Within a selection, Sigma ANDs field criteria together.
    return bool(field_results) and all(field_results)


def _extract_selection_names(condition: str) -> list[str]:
    """Pull selection identifiers from a simple Sigma condition string."""
    # Tokens that are not boolean operators / 1of/allof keywords.
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition or "")
    skip = {
        "and",
        "or",
        "not",
        "of",
        "them",
        "all",
        "allof",
        "oneof",
        "true",
        "false",
    }
    return [t for t in tokens if t.lower() not in skip]


def _condition_matches(
    detection: dict[str, Any],
    line: str,
) -> bool:
    """
    Evaluate a simplified Sigma condition against one log line.

    Supports common patterns:
      - ``selection``
      - ``selection_a or selection_b``
      - ``selection_a and selection_b``
      - ``1 of them`` / ``any of them``
      - ``all of them``
    Falls back to OR across all selection blocks if the expression is exotic.
    """
    condition = str(detection.get("condition", "")).strip().lower()
    selections = {
        k: v
        for k, v in detection.items()
        if k != "condition" and not str(k).startswith("timeframe")
    }
    if not selections:
        return False

    eval_map = {name: _selection_matches_line(body, line) for name, body in selections.items()}

    if not condition:
        return any(eval_map.values())

    if condition in {"1 of them", "any of them", "1of them"}:
        return any(eval_map.values())
    if condition in {"all of them", "allof them"}:
        return all(eval_map.values())

    # Replace selection names with boolean literals and eval safely.
    expr = condition
    # Prefer longer names first to avoid partial replacements.
    for name in sorted(eval_map.keys(), key=len, reverse=True):
        expr = re.sub(
            rf"\b{re.escape(name.lower())}\b",
            "True" if eval_map[name] else "False",
            expr,
        )

    # Strip unsupported keywords that may remain.
    if re.search(r"\bof\b", expr):
        # e.g. "1 of selection*" — fallback to OR of referenced / all.
        names = _extract_selection_names(condition)
        if names:
            return any(eval_map.get(n, False) for n in names if n in eval_map) or any(
                eval_map.values()
            )
        return any(eval_map.values())

    # Only allow boolean ops after substitution.
    if re.fullmatch(r"[TrueFalsandornot()\s]+", expr):
        try:
            return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307 — constrained
        except Exception:
            return any(eval_map.values())

    names = _extract_selection_names(condition)
    if names:
        # Default unknown glue to OR (common in web rules).
        if " and " in condition and " or " not in condition:
            return all(eval_map.get(n, False) for n in names if n in eval_map)
        return any(eval_map.get(n, False) for n in names if n in eval_map)
    return any(eval_map.values())


def _fallback_match_logs(
    rule: MappingLike,
    log_lines: Sequence[str],
) -> tuple[bool, int, list[str]]:
    """Regex/substring fallback matcher driven by the Sigma detection block."""
    detection = rule.get("detection") or {}
    if not isinstance(detection, dict):
        return False, 0, []

    matched_lines: list[str] = []
    for line in log_lines:
        if _condition_matches(detection, line):
            matched_lines.append(line)
    return bool(matched_lines), len(matched_lines), matched_lines


def _pysigma_validate_syntax(sigma_yaml_str: str) -> tuple[bool, Optional[str], Optional[Any]]:
    """
    Validate Sigma syntax via pySigma.

    Returns:
        (valid, error_message, SigmaRule_or_None)
    """
    if not _PYSIGMA_AVAILABLE or SigmaRule is None:
        return False, _PYSIGMA_IMPORT_ERROR or "pySigma not installed", None
    try:
        rule_obj = SigmaRule.from_yaml(sigma_yaml_str)
        return True, None, rule_obj
    except Exception as exc:
        # Catch SigmaError and any backend/pipeline surprises.
        return False, f"pySigma validation error: {exc}", None


def _try_pysigma_backend_smoke(rule_obj: Any) -> Optional[str]:
    """
    Optionally exercise a conversion backend; return warning string on failure.

    Conversion is not required for local log matching but surfaces environment
    dependency issues early (e.g. missing pysigma-backend-*).
    """
    try:
        from sigma.backends.splunk import SplunkBackend  # type: ignore

        backend = SplunkBackend()
        _ = backend.convert_rule(rule_obj)
        return None
    except Exception as exc:
        msg = f"pySigma backend conversion skipped/failed: {exc}"
        logger.info(msg)
        return msg


def validate_sigma_rule_locally(
    sigma_yaml_str: str,
    log_file_path: str = DEFAULT_LOG_PATH,
) -> dict:
    """
    Validate a Sigma rule and evaluate it against a local log delta file.

    Uses ``pySigma`` (``SigmaRule.from_yaml``) for syntax validation when
    available. Matching against ``log_file_path`` is performed with a local
    detection evaluator (field-agnostic substring/regex), with the same logic
    serving as a safe fallback if pySigma or backends fail.

    Args:
        sigma_yaml_str: Full Sigma rule document as a YAML string.
        log_file_path: Path to the isolated log delta file
            (default ``./output/test_run.log``).

    Returns:
        Dictionary with keys:

        - ``valid_syntax`` (bool)
        - ``matched`` (bool)
        - ``match_count`` (int)
        - ``matched_lines`` (list[str])
        - ``error_message`` (str | None)

        Additional diagnostic keys may be present: ``engine``, ``backend_warning``.
    """
    result: dict[str, Any] = {
        "valid_syntax": False,
        "matched": False,
        "match_count": 0,
        "matched_lines": [],
        "error_message": None,
        "engine": "fallback",
        "backend_warning": None,
        "log_file_path": os.path.abspath(log_file_path),
    }

    # --- Syntax validation (pySigma preferred) ---
    rule_dict: Optional[dict[str, Any]] = None
    pysigma_ok, pysigma_err, rule_obj = _pysigma_validate_syntax(sigma_yaml_str)

    if pysigma_ok and rule_obj is not None:
        result["valid_syntax"] = True
        result["engine"] = "pysigma"
        result["backend_warning"] = _try_pysigma_backend_smoke(rule_obj)
        try:
            rule_dict = _parse_sigma_yaml(sigma_yaml_str)
        except ValueError as exc:
            # Extremely unlikely if pySigma accepted it.
            result["error_message"] = str(exc)
            return result
    else:
        # Fallback: YAML + structural checks.
        try:
            rule_dict = _parse_sigma_yaml(sigma_yaml_str)
            ok, struct_err = _validate_sigma_structure(rule_dict)
            result["valid_syntax"] = ok
            result["engine"] = "fallback"
            if not ok:
                result["error_message"] = struct_err or pysigma_err
                return result
            if pysigma_err:
                result["backend_warning"] = pysigma_err
        except ValueError as exc:
            result["valid_syntax"] = False
            result["error_message"] = str(exc)
            return result

    # --- Log evaluation ---
    try:
        log_lines = _read_log_lines(log_file_path)
    except FileNotFoundError as exc:
        result["error_message"] = str(exc)
        return result
    except OSError as exc:
        result["error_message"] = f"Failed to read log file: {exc}"
        return result

    assert rule_dict is not None
    try:
        matched, count, lines = _fallback_match_logs(rule_dict, log_lines)
    except Exception as exc:
        result["error_message"] = f"Match evaluation failed: {exc}"
        return result

    result["matched"] = matched
    result["match_count"] = count
    result["matched_lines"] = lines
    return result


def write_log_delta_file(
    log_lines: Sequence[str],
    log_file_path: str = DEFAULT_LOG_PATH,
) -> str:
    """
    Persist isolated log-delta lines for validation runs.

    Args:
        log_lines: Lines to write (one event per line).
        log_file_path: Destination path (parent dirs created as needed).

    Returns:
        Absolute path written.
    """
    path = Path(log_file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(str(ln) for ln in log_lines) + "\n", encoding="utf-8")
    return str(path.resolve())


def validation_result_to_json(result: dict[str, Any], *, indent: int = 2) -> str:
    """Serialize a validation result dictionary to JSON."""
    return json.dumps(result, indent=indent, ensure_ascii=False)


class RuleValidator:
    """Convenience object wrapper around ``validate_sigma_rule_locally``."""

    def __init__(self, default_log_path: str = DEFAULT_LOG_PATH) -> None:
        self.default_log_path = default_log_path

    def validate_sigma_rule_locally(
        self,
        sigma_yaml_str: str,
        log_file_path: Optional[str] = None,
    ) -> dict:
        """See module-level ``validate_sigma_rule_locally``."""
        return validate_sigma_rule_locally(
            sigma_yaml_str,
            log_file_path=log_file_path or self.default_log_path,
        )
