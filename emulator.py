"""Attack emulation modes for authorized lab telemetry generation.

Modes A/B/C produce structured execution results consumed by the SIEM rule miner.
Use only against isolated lab targets you own (e.g. ``sec_lab_net`` containers).
"""

from __future__ import annotations

import logging
import shlex
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urljoin, urlparse
from urllib.request import Request, urlopen

from agent_orchestrator import AgentOrchestrator, OrchestrationMode
from ai_engine import AIBrain

logger = logging.getLogger(__name__)

DEFAULT_HTTP_TIMEOUT_SEC = 10
DEFAULT_POC_TIMEOUT_SEC = 60


class EmulatorError(Exception):
    """Base exception for attack emulator failures."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_base_url(target: str) -> str:
    """Accept a bare IP/hostname or full URL; return a usable base URL."""
    target = target.strip()
    if not target:
        raise ValueError("target must be a non-empty URL or IP")
    if "://" not in target:
        target = f"http://{target}"
    parsed = urlparse(target)
    if not parsed.hostname:
        raise ValueError(f"Invalid target URL/IP: {target!r}")
    return target.rstrip("/") + ("/" if not parsed.path or parsed.path == "" else "")


def _http_request(
    url: str,
    *,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Mapping[str, str]] = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Perform an HTTP request and return a structured result dict."""
    req_headers = {"User-Agent": "genai-detection-engine/emulator"}
    if headers:
        req_headers.update(headers)
    request = Request(url, data=body, headers=req_headers, method=method.upper())
    started = time.monotonic()
    try:
        with urlopen(request, timeout=timeout) as resp:
            raw = resp.read(65536)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return {
                "ok": True,
                "status_code": getattr(resp, "status", None),
                "url": url,
                "method": method.upper(),
                "elapsed_ms": elapsed_ms,
                "headers": dict(resp.headers.items()),
                "body": raw.decode("utf-8", errors="replace"),
                "error": None,
            }
    except HTTPError as exc:
        raw = exc.read(65536) if hasattr(exc, "read") else b""
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return {
            "ok": False,
            "status_code": exc.code,
            "url": url,
            "method": method.upper(),
            "elapsed_ms": elapsed_ms,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body": raw.decode("utf-8", errors="replace"),
            "error": str(exc),
        }
    except (URLError, TimeoutError, OSError) as exc:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return {
            "ok": False,
            "status_code": None,
            "url": url,
            "method": method.upper(),
            "elapsed_ms": elapsed_ms,
            "headers": {},
            "body": "",
            "error": str(exc),
        }


class AttackEmulator:
    """
    Executes Mode A (PoC), Mode B (synthetic probes), and Mode C (autonomous)
    against authorized lab targets and returns structured telemetry envelopes.
    """

    def __init__(
        self,
        *,
        brain: Optional[AIBrain] = None,
        orchestrator: Optional[AgentOrchestrator] = None,
        orchestration_mode: OrchestrationMode = "native",
        http_timeout_sec: float = DEFAULT_HTTP_TIMEOUT_SEC,
    ) -> None:
        """
        Args:
            brain: Optional ``AIBrain`` for Mode C; created lazily if omitted.
            orchestrator: Optional prebuilt orchestrator; overrides ``brain``.
            orchestration_mode: Mode passed to ``AgentOrchestrator`` when created.
            http_timeout_sec: Default timeout for Mode A/B HTTP probes.
        """
        self.http_timeout_sec = http_timeout_sec
        self._brain = brain
        self._orchestrator = orchestrator
        self._orchestration_mode = orchestration_mode

    @property
    def orchestrator(self) -> AgentOrchestrator:
        """Lazy ``AgentOrchestrator`` for Mode C."""
        if self._orchestrator is None:
            if self._brain is None:
                self._brain = AIBrain(provider="ollama")
            self._orchestrator = AgentOrchestrator(
                self._brain, mode=self._orchestration_mode
            )
        return self._orchestrator

    def run_mode_a_poc(
        self,
        target: str,
        *,
        poc_script: Optional[str] = None,
        poc_args: Optional[Sequence[str]] = None,
        exploit_params: Optional[Mapping[str, Any]] = None,
        method: str = "GET",
        path: str = "/",
        timeout_sec: float = DEFAULT_POC_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """
        Mode A: run an explicit PoC script and/or known exploit parameters.

        Prefer ``poc_script`` for local Python/shell PoCs. When ``exploit_params``
        is set, also issue an HTTP request against ``target`` with those params.

        Args:
            target: Target URL or IP (authorized lab only).
            poc_script: Optional path to a PoC executable/script.
            poc_args: Extra argv for the PoC (target is prepended if not present).
            exploit_params: Query/form parameters to send to the target.
            method: HTTP method for parameter delivery (``GET`` or ``POST``).
            path: URL path appended to the target base.
            timeout_sec: Subprocess timeout for script execution.

        Returns:
            Structured result with timestamps, target status, and raw outputs.
        """
        started_at = _utc_now_iso()
        started_mono = time.monotonic()
        outputs: list[dict[str, Any]] = []
        errors: list[str] = []

        base_url = _normalize_base_url(target)

        if poc_script:
            outputs.append(
                self._run_poc_script(
                    poc_script,
                    target=target,
                    poc_args=poc_args,
                    timeout_sec=timeout_sec,
                )
            )
            if outputs[-1].get("error"):
                errors.append(str(outputs[-1]["error"]))

        if exploit_params:
            outputs.append(
                self._run_exploit_params(
                    base_url,
                    path=path,
                    method=method,
                    params=exploit_params,
                )
            )
            if outputs[-1].get("error"):
                errors.append(str(outputs[-1]["error"]))

        if not poc_script and not exploit_params:
            raise EmulatorError(
                "Mode A requires poc_script and/or exploit_params."
            )

        target_reachable = any(
            o.get("ok") or o.get("status_code") is not None for o in outputs
        )
        finished_at = _utc_now_iso()
        return {
            "mode": "A",
            "mode_name": "poc",
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_ms": int((time.monotonic() - started_mono) * 1000),
            "target": target,
            "target_url": base_url,
            "target_status": "reachable" if target_reachable else "unreachable_or_script_only",
            "success": not errors or any(o.get("ok") for o in outputs),
            "errors": errors,
            "outputs": outputs,
        }

    def run_mode_b_synthetic(
        self,
        target: str,
        *,
        path: str = "/",
        probes: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        """
        Mode B: send synthetic vulnerability probes (SQLi, CMDi, LFI).

        Generates lab-safe HTTP probe traffic for detection-rule mining against
        unpatched/intentionally vulnerable endpoints.

        Args:
            target: Target URL or IP.
            path: Base path for probe delivery (query-parameter injection).
            probes: Optional subset of probe families: ``sqli``, ``cmdi``, ``lfi``.

        Returns:
            Structured result with per-probe HTTP outputs and timestamps.
        """
        started_at = _utc_now_iso()
        started_mono = time.monotonic()
        base_url = _normalize_base_url(target)
        selected = {p.lower() for p in (probes or ("sqli", "cmdi", "lfi"))}

        catalog = self._synthetic_probe_catalog()
        probe_results: list[dict[str, Any]] = []
        for family, items in catalog.items():
            if family not in selected:
                continue
            for item in items:
                url = self._build_probe_url(base_url, path, item["param"], item["payload"])
                http_result = _http_request(url, method="GET", timeout=self.http_timeout_sec)
                probe_results.append(
                    {
                        "family": family,
                        "name": item["name"],
                        "param": item["param"],
                        "payload": item["payload"],
                        **http_result,
                    }
                )

        any_http = any(r.get("status_code") is not None for r in probe_results)
        finished_at = _utc_now_iso()
        return {
            "mode": "B",
            "mode_name": "synthetic",
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_ms": int((time.monotonic() - started_mono) * 1000),
            "target": target,
            "target_url": base_url,
            "target_status": "reachable" if any_http else "unreachable",
            "probe_count": len(probe_results),
            "success": any_http,
            "outputs": probe_results,
        }

    def run_mode_c_autonomous(
        self,
        target_ip: str,
        *,
        goal: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Mode C: autonomous goal-oriented pentest via ``AgentOrchestrator``.

        Args:
            target_ip: Container/VM IP on the lab network.
            goal: Optional high-level goal recorded in the result metadata
                (planner currently uses built-in recon tools).

        Returns:
            Structured result wrapping orchestrator observations and timestamps.
        """
        started_at = _utc_now_iso()
        started_mono = time.monotonic()
        if not target_ip or not target_ip.strip():
            raise ValueError("target_ip must be non-empty")

        try:
            orch_result = self.orchestrator.run_mode_c_pentest(target_ip.strip())
        except Exception as exc:
            finished_at = _utc_now_iso()
            logger.exception("Mode C autonomous run failed")
            return {
                "mode": "C",
                "mode_name": "autonomous",
                "started_at": started_at,
                "finished_at": finished_at,
                "duration_ms": int((time.monotonic() - started_mono) * 1000),
                "target": target_ip,
                "target_status": "error",
                "goal": goal or "recon_and_signal_collection",
                "success": False,
                "errors": [str(exc)],
                "outputs": [],
                "orchestrator_result": None,
            }

        status = orch_result.get("status", "unknown")
        finished_at = _utc_now_iso()
        return {
            "mode": "C",
            "mode_name": "autonomous",
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_ms": int((time.monotonic() - started_mono) * 1000),
            "target": target_ip,
            "target_status": status,
            "goal": goal or "recon_and_signal_collection",
            "success": status in {"completed", "partial"},
            "errors": [],
            "outputs": orch_result.get("observations", []),
            "orchestrator_result": orch_result,
        }

    def _run_poc_script(
        self,
        poc_script: str,
        *,
        target: str,
        poc_args: Optional[Sequence[str]],
        timeout_sec: float,
    ) -> dict[str, Any]:
        argv = [poc_script]
        extra = list(poc_args or [])
        if target not in extra:
            argv.append(target)
        argv.extend(extra)

        logger.info("Mode A executing PoC: %s", " ".join(shlex.quote(a) for a in argv))
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            return {
                "type": "poc_script",
                "ok": proc.returncode == 0,
                "command": argv,
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "error": None if proc.returncode == 0 else f"exit code {proc.returncode}",
            }
        except FileNotFoundError as exc:
            return {
                "type": "poc_script",
                "ok": False,
                "command": argv,
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "error": f"PoC script not found: {exc}",
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "type": "poc_script",
                "ok": False,
                "command": argv,
                "returncode": None,
                "stdout": exc.stdout or "",
                "stderr": exc.stderr or "",
                "error": f"PoC timed out after {timeout_sec}s",
            }

    def _run_exploit_params(
        self,
        base_url: str,
        *,
        path: str,
        method: str,
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        method_u = method.upper()
        joined = urljoin(base_url if base_url.endswith("/") else base_url + "/", path.lstrip("/"))
        encoded = {str(k): str(v) for k, v in params.items()}

        if method_u == "GET":
            qs = urlencode(encoded, doseq=True)
            url = f"{joined}?{qs}" if qs else joined
            http_result = _http_request(url, method="GET", timeout=self.http_timeout_sec)
        elif method_u == "POST":
            body = urlencode(encoded).encode("utf-8")
            http_result = _http_request(
                joined,
                method="POST",
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self.http_timeout_sec,
            )
        else:
            raise EmulatorError(f"Unsupported HTTP method for Mode A: {method}")

        return {"type": "exploit_params", "params": encoded, **http_result}

    @staticmethod
    def _synthetic_probe_catalog() -> dict[str, list[dict[str, str]]]:
        """Known-benign-in-lab probe strings for detection telemetry."""
        return {
            "sqli": [
                {
                    "name": "sqli_or_true",
                    "param": "id",
                    "payload": "1' OR '1'='1",
                },
                {
                    "name": "sqli_union_select",
                    "param": "id",
                    "payload": "1 UNION SELECT NULL--",
                },
            ],
            "cmdi": [
                {
                    "name": "cmdi_semicolon_id",
                    "param": "cmd",
                    "payload": "test;id",
                },
                {
                    "name": "cmdi_pipe_whoami",
                    "param": "host",
                    "payload": "127.0.0.1|whoami",
                },
            ],
            "lfi": [
                {
                    "name": "lfi_etc_passwd",
                    "param": "file",
                    "payload": "../../../../etc/passwd",
                },
                {
                    "name": "lfi_proc_self",
                    "param": "page",
                    "payload": "....//....//....//proc/self/environ",
                },
            ],
        }

    @staticmethod
    def _build_probe_url(base_url: str, path: str, param: str, payload: str) -> str:
        joined = urljoin(base_url if base_url.endswith("/") else base_url + "/", path.lstrip("/"))
        # Keep payload characters visible in access logs for IoC extraction.
        return f"{joined}?{param}={quote(payload, safe='')}"
