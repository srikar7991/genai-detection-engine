"""Container log capture and baseline/attack delta analysis for SIEM rule mining."""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

import docker
from docker.errors import APIError, DockerException, NotFound

logger = logging.getLogger(__name__)

# Routine noise commonly seen in web/app containers and healthchecks.
_NOISE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bhealth\s*check\b",
        r"\bhealthz\b",
        r"\breadiness\b",
        r"\bliveness\b",
        r"/health(?:check)?(?:/|\s|$|\?)",
        r"/ready(?:z)?(?:/|\s|$|\?)",
        r"/live(?:z)?(?:/|\s|$|\?)",
        r"\bGET\s+/favicon\.ico\b",
        r"\bOPTIONS\s+",
        r"\bkeepalive\b",
        r"\bping\b.*\bok\b",
        r"\"GET / \" (?:200|301|302)",
        r"\bmetrics\b",
        r"\bprometheus\b",
        r"nginx: worker process",
        r"Starting\s+(?:apache|nginx|httpd)",
        r"AH00558:",  # Apache could not reliably determine FQDN
    )
)

_URI_RE = re.compile(
    r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)|"
    r"(?:path|uri|url)[=:]\s*([\"']?)(/[^\s\"']+)\1|"
    r"https?://[^\s\"']+",
    re.IGNORECASE,
)
_STATUS_RE = re.compile(
    r"(?:\"\s+|status[=:]\s*|HTTP/\d\.\d\"?\s+)(\d{3})\b",
    re.IGNORECASE,
)
_PROCESS_RE = re.compile(
    r"\b(?:exec(?:ute)?|spawn|popen|system|bash|sh|cmd\.exe|powershell|"
    r"wget|curl|nc|ncat|python(?:3)?|perl|ruby)\b"
    r"(?:[^\n]{0,120})?",
    re.IGNORECASE,
)
_SQLI_HINT_RE = re.compile(
    r"(?:union\s+select|or\s+['\"]?\d['\"]?\s*=\s*['\"]?\d|sleep\s*\(|information_schema)",
    re.IGNORECASE,
)
_LFI_HINT_RE = re.compile(
    r"(?:\.\./|/etc/passwd|/proc/self|\\\\windows\\\\system32)",
    re.IGNORECASE,
)
_CMDI_HINT_RE = re.compile(
    r"(?:;|\||`|\$\().*(?:whoami|id|cat|uname)",
    re.IGNORECASE,
)


class LogCollectorError(Exception):
    """Base exception for log collector failures."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _decode_log_chunk(chunk: Any) -> str:
    if isinstance(chunk, bytes):
        return chunk.decode("utf-8", errors="replace")
    return str(chunk)


def _split_lines(text: str) -> list[str]:
    return [ln.rstrip("\r") for ln in text.splitlines() if ln.strip()]


def _is_noise_line(line: str) -> bool:
    return any(p.search(line) for p in _NOISE_PATTERNS)


class LogCollector:
    """
    Streams and captures Docker container logs for baseline vs attack comparison.

    The delta algorithm subtracts exact baseline string matches and filters routine
    healthcheck/application noise, then extracts IoCs from the remaining lines.
    """

    def __init__(self) -> None:
        self._client: Optional[docker.DockerClient] = None
        # Cursor: ISO timestamp of last attack-window start (exclusive lower bound).
        self._attack_since: Optional[str] = None
        self._last_baseline: list[str] = []

    @property
    def client(self) -> docker.DockerClient:
        """Lazy Docker client from the local environment."""
        if self._client is None:
            try:
                self._client = docker.from_env()
                self._client.ping()
            except DockerException as exc:
                raise LogCollectorError(
                    "Docker daemon unavailable. Start Docker Desktop or the Docker service."
                ) from exc
        return self._client

    def stream_logs(
        self,
        container_id: str,
        *,
        since: Optional[str] = None,
        until: Optional[str] = None,
        tail: Optional[str | int] = None,
        follow: bool = False,
        timestamps: bool = True,
    ) -> list[str]:
        """
        Fetch (or briefly follow) container logs and return normalized lines.

        Args:
            container_id: Container ID or name.
            since: Docker ``since`` timestamp or relative string.
            until: Docker ``until`` timestamp or relative string.
            tail: Number of lines from the end (``all`` or int).
            follow: If True, stream until the generator ends (prefer finite windows).
            timestamps: Include Docker timestamps in each line.

        Returns:
            List of decoded log lines.
        """
        container = self._get_container(container_id)
        kwargs: dict[str, Any] = {
            "stdout": True,
            "stderr": True,
            "timestamps": timestamps,
            "follow": follow,
        }
        if since is not None:
            kwargs["since"] = since
        if until is not None:
            kwargs["until"] = until
        if tail is not None:
            kwargs["tail"] = tail

        try:
            raw = container.logs(**kwargs)
        except APIError as exc:
            raise LogCollectorError(
                f"Failed to read logs for {container_id}: {exc}"
            ) from exc

        if follow:
            # Streaming generator path — drain what is currently available.
            lines: list[str] = []
            try:
                for chunk in raw:
                    lines.extend(_split_lines(_decode_log_chunk(chunk)))
            except APIError as exc:
                raise LogCollectorError(f"Log stream interrupted: {exc}") from exc
            return lines

        return _split_lines(_decode_log_chunk(raw))

    def capture_baseline_logs(
        self,
        container_id: str,
        duration_sec: float = 5,
    ) -> list[str]:
        """
        Capture quiet-period logs to establish a noise baseline.

        Sleeps ``duration_sec`` while the target is idle, then reads logs emitted
        during that window. Also records an attack cursor for later captures.

        Args:
            container_id: Container ID or name.
            duration_sec: Idle observation window in seconds (default 5).

        Returns:
            Baseline log lines (may be empty if the container is silent).
        """
        if duration_sec < 0:
            raise ValueError("duration_sec must be >= 0")

        self._get_container(container_id)  # validate early
        window_start = datetime.now(timezone.utc)
        logger.info(
            "Capturing baseline logs for %s over %.1fs",
            container_id[:12],
            duration_sec,
        )
        time.sleep(duration_sec)
        window_end = datetime.now(timezone.utc)

        lines = self.stream_logs(
            container_id,
            since=window_start.timestamp(),
            until=window_end.timestamp(),
            timestamps=True,
        )
        self._last_baseline = list(lines)
        # Attack capture starts after baseline window.
        self._attack_since = window_end.isoformat()
        logger.info("Baseline captured: %d lines", len(lines))
        return lines

    def capture_attack_logs(
        self,
        container_id: str,
        *,
        since: Optional[str] = None,
        settle_sec: float = 1.0,
    ) -> list[str]:
        """
        Capture logs after an attack/emulation window.

        Uses the cursor set by ``capture_baseline_logs`` unless ``since`` is given.
        A short settle delay allows buffered access logs to flush.

        Args:
            container_id: Container ID or name.
            since: Optional Docker ``since`` override (ISO or unix timestamp).
            settle_sec: Brief wait before reading logs.

        Returns:
            Attack-window log lines.
        """
        self._get_container(container_id)
        if settle_sec > 0:
            time.sleep(settle_sec)

        since_value: Any = since
        if since_value is None:
            if self._attack_since is not None:
                since_value = self._attack_since
            else:
                # Fallback: last 2 minutes of logs if no baseline was taken.
                since_value = int(time.time()) - 120
                logger.warning(
                    "No baseline cursor; capturing attack logs since %s", since_value
                )

        # Docker accepts ISO8601 strings or unix timestamps.
        if isinstance(since_value, str):
            try:
                # Prefer float/int unix for broader daemon compatibility.
                dt = datetime.fromisoformat(since_value.replace("Z", "+00:00"))
                since_value = dt.timestamp()
            except ValueError:
                pass

        lines = self.stream_logs(
            container_id,
            since=since_value,
            timestamps=True,
        )
        logger.info("Attack logs captured: %d lines", len(lines))
        return lines

    def calculate_log_delta(
        self,
        baseline_logs: Sequence[str],
        attack_logs: Sequence[str],
    ) -> dict[str, Any]:
        """
        Compute the attack-only log delta and extract IoCs.

        Algorithm:
            1. Remove lines that exactly match any baseline string.
            2. Filter healthcheck / routine application noise.
            3. Return remaining delta lines and extracted IoCs.

        Args:
            baseline_logs: Lines from ``capture_baseline_logs``.
            attack_logs: Lines from ``capture_attack_logs``.

        Returns:
            Dict with ``delta_lines``, ``filtered_noise``, ``iocs``, and counts.
        """
        baseline_set = {ln.strip() for ln in baseline_logs if ln.strip()}
        # Also match baseline content with timestamps stripped for robustness.
        baseline_body = {_strip_docker_timestamp(ln) for ln in baseline_set}

        removed_exact: list[str] = []
        noise_filtered: list[str] = []
        delta_lines: list[str] = []

        for line in attack_logs:
            stripped = line.strip()
            if not stripped:
                continue
            body = _strip_docker_timestamp(stripped)
            if stripped in baseline_set or body in baseline_body:
                removed_exact.append(stripped)
                continue
            if _is_noise_line(stripped) or _is_noise_line(body):
                noise_filtered.append(stripped)
                continue
            delta_lines.append(stripped)

        iocs = extract_iocs(delta_lines)
        return {
            "calculated_at": _utc_now_iso(),
            "baseline_count": len(baseline_logs),
            "attack_count": len(attack_logs),
            "removed_exact_count": len(removed_exact),
            "filtered_noise_count": len(noise_filtered),
            "delta_count": len(delta_lines),
            "delta_lines": delta_lines,
            "filtered_noise": noise_filtered,
            "iocs": iocs,
        }

    def _get_container(self, container_id: str) -> Any:
        if not container_id or not str(container_id).strip():
            raise ValueError("container_id must be non-empty")
        try:
            return self.client.containers.get(container_id.strip())
        except NotFound as exc:
            raise LogCollectorError(f"Container not found: {container_id}") from exc
        except APIError as exc:
            raise LogCollectorError(f"Docker API error: {exc}") from exc


def _strip_docker_timestamp(line: str) -> str:
    """Remove leading RFC3339 timestamp Docker may prepend to log lines."""
    # Example: 2024-01-01T12:00:00.123456789Z message
    m = re.match(
        r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\s+(.*)$",
        line,
    )
    return m.group(1) if m else line


def extract_iocs(lines: Sequence[str]) -> dict[str, list[str]]:
    """
    Extract key Indicators of Compromise from attack-delta log lines.

    Returns:
        Dict with keys ``uris``, ``status_codes``, ``process_calls``,
        ``sqli_hints``, ``cmdi_hints``, ``lfi_hints``.
    """
    uris: set[str] = set()
    statuses: set[str] = set()
    processes: set[str] = set()
    sqli: set[str] = set()
    cmdi: set[str] = set()
    lfi: set[str] = set()

    for line in lines:
        body = _strip_docker_timestamp(line)
        for match in _URI_RE.finditer(body):
            candidate = next((g for g in match.groups() if g), None)
            if candidate and candidate not in {"'", '"'}:
                uris.add(candidate[:500])
        for match in _STATUS_RE.finditer(body):
            statuses.add(match.group(1))
        for match in _PROCESS_RE.finditer(body):
            processes.add(match.group(0).strip()[:200])
        if _SQLI_HINT_RE.search(body):
            sqli.add(body[:300])
        if _CMDI_HINT_RE.search(body):
            cmdi.add(body[:300])
        if _LFI_HINT_RE.search(body):
            lfi.add(body[:300])

    return {
        "uris": sorted(uris),
        "status_codes": sorted(statuses),
        "process_calls": sorted(processes),
        "sqli_hints": sorted(sqli),
        "cmdi_hints": sorted(cmdi),
        "lfi_hints": sorted(lfi),
    }


# Module-level helpers matching the requested function signatures.


def capture_baseline_logs(
    container_id: str,
    duration_sec: float = 5,
    *,
    collector: Optional[LogCollector] = None,
) -> list[str]:
    """Capture baseline logs; see ``LogCollector.capture_baseline_logs``."""
    coll = collector or LogCollector()
    return coll.capture_baseline_logs(container_id, duration_sec=duration_sec)


def capture_attack_logs(
    container_id: str,
    *,
    collector: Optional[LogCollector] = None,
    since: Optional[str] = None,
    settle_sec: float = 1.0,
) -> list[str]:
    """Capture attack logs; see ``LogCollector.capture_attack_logs``."""
    coll = collector or LogCollector()
    return coll.capture_attack_logs(
        container_id, since=since, settle_sec=settle_sec
    )


def calculate_log_delta(
    baseline_logs: Sequence[str],
    attack_logs: Sequence[str],
) -> dict[str, Any]:
    """Calculate attack log delta; see ``LogCollector.calculate_log_delta``."""
    return LogCollector().calculate_log_delta(baseline_logs, attack_logs)
