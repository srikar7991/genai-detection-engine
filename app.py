"""Streamlit UI for the Autonomous Detection Engine & SIEM Rule Miner."""

from __future__ import annotations

import json
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import streamlit as st

from agent_orchestrator import AgentOrchestrator
from ai_engine import (
    AIBrain,
    AIEngineError,
    DEFAULT_OLLAMA_MODEL,
    OLLAMA_MODEL_CHOICES,
)
from emulator import AttackEmulator, EmulatorError
from lab_manager import LabManager, LabManagerError
from log_collector import LogCollector, LogCollectorError
from mitre_mapper import map_attack_to_mitre
from rule_generator import generate_multi_siem_rules
from rule_validator import (
    validate_sigma_rule_locally,
    write_log_delta_file,
)

OUTPUT_DIR = Path("./output")
DEFAULT_LOG_PATH = OUTPUT_DIR / "test_run.log"
README_PATH = Path(__file__).resolve().parent / "README.md"
FULL_GUIDE_PATH = Path(__file__).resolve().parent / "docs" / "FULL_GUIDE.md"

LAB_IMAGES = {
    "DVWA (vulnerables/web-dvwa)": {
        "image": "vulnerables/web-dvwa",
        "port": 80,
        "host_port": 8080,
        "attack_type": "Web Exploit",
    },
    "OWASP Juice Shop (bkimminich/juice-shop)": {
        "image": "bkimminich/juice-shop",
        "port": 3000,
        "host_port": 3000,
        "attack_type": "Web Exploit",
    },
}

ATTACK_TYPE_BY_MODE = {
    "A": "Web Exploit",
    "B": "Command Injection",
    "C": "Web Exploit",
}

DEFAULT_OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
ENV_FILE_PATH = Path(__file__).resolve().parent / ".env"


def is_docker_running() -> bool:
    """
    Return True if the local Docker daemon responds to a ping.

    Uses ``docker.from_env().ping()``. Any SDK/daemon error is treated as offline.
    """
    try:
        import docker
        from docker.errors import DockerException
    except ImportError:
        return False

    try:
        client = docker.from_env()
        return bool(client.ping())
    except DockerException:
        return False
    except Exception:
        return False


def _read_env_value(key: str) -> Optional[str]:
    """Return ``key`` from ``os.environ``, falling back to a project ``.env`` file."""
    import os

    value = os.environ.get(key)
    if value and value.strip():
        return value.strip()

    if not ENV_FILE_PATH.is_file():
        return None

    try:
        for raw in ENV_FILE_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _, val = line.partition("=")
            if name.strip() != key:
                continue
            cleaned = val.strip().strip("'").strip('"')
            return cleaned or None
    except OSError:
        return None
    return None


def is_ai_engine_ready(engine_type: str) -> tuple[bool, str]:
    """
    Verify the selected AI engine is reachable / credentialed before LLM calls.

    Args:
        engine_type: Active AI engine id (``ollama``, ``openai``, ``claude``).

    Returns:
        ``(True, "")`` when ready, otherwise ``(False, error_message)``.
    """
    engine = (engine_type or "").strip().lower()

    if engine == "ollama":
        try:
            import requests

            response = requests.get(DEFAULT_OLLAMA_TAGS_URL, timeout=3)
            if response.ok:
                return True, ""
            return (
                False,
                "Ollama service is not running on localhost:11434. Please start Ollama.",
            )
        except Exception:
            return (
                False,
                "Ollama service is not running on localhost:11434. Please start Ollama.",
            )

    if engine in {"openai", "crewai"}:
        if _read_env_value("OPENAI_API_KEY"):
            return True, ""
        return False, "Missing OPENAI_API_KEY environment variable."

    if engine == "claude":
        if _read_env_value("ANTHROPIC_API_KEY"):
            return True, ""
        return False, "Missing ANTHROPIC_API_KEY environment variable."

    return False, f"Unsupported AI engine type: {engine_type!r}."


def _init_state() -> None:
    defaults: dict[str, Any] = {
        "lab_manager": None,
        "log_collector": None,
        "deployed_target": None,
        "pipeline_result": None,
        "pipeline_error": None,
        "last_run_at": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _get_lab_manager() -> LabManager:
    if st.session_state.lab_manager is None:
        st.session_state.lab_manager = LabManager()
    return st.session_state.lab_manager


def _get_log_collector() -> LogCollector:
    if st.session_state.log_collector is None:
        st.session_state.log_collector = LogCollector()
    return st.session_state.log_collector


def _inject_css() -> None:
    st.markdown(
        """
        <style>
        .main-header {
            font-size: 1.75rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            margin-bottom: 0.25rem;
        }
        .sub-header {
            color: #5c6b7a;
            margin-bottom: 1.25rem;
        }
        .badge {
            display: inline-block;
            padding: 0.25rem 0.65rem;
            margin: 0.2rem 0.35rem 0.2rem 0;
            border-radius: 999px;
            font-size: 0.85rem;
            font-weight: 600;
            border: 1px solid transparent;
        }
        .badge-tactic {
            background: #e8f1ff;
            color: #1a4b8c;
            border-color: #b7d0f5;
        }
        .badge-tech {
            background: #f3e8ff;
            color: #5b21b6;
            border-color: #d8b4fe;
        }
        .badge-pass {
            background: #dcfce7;
            color: #166534;
            border-color: #86efac;
        }
        .badge-fail {
            background: #fee2e2;
            color: #991b1b;
            border-color: #fca5a5;
        }
        .report-section h3 {
            border-bottom: 1px solid #e5e7eb;
            padding-bottom: 0.35rem;
            margin-top: 1.25rem;
        }
        div[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0f172a 0%, #1e293b 100%);
        }
        div[data-testid="stSidebar"] * {
            color: #e2e8f0 !important;
        }
        div[data-testid="stSidebar"] .stSelectbox label,
        div[data-testid="stSidebar"] .stRadio label,
        div[data-testid="stSidebar"] .stTextInput label,
        div[data-testid="stSidebar"] .stNumberInput label {
            color: #94a3b8 !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _build_brain(provider: str, model: Optional[str] = None) -> AIBrain:
    """Construct an ``AIBrain``, passing ``model`` through for Ollama (and others)."""
    kwargs: dict[str, Any] = {"provider": provider}  # type: ignore[dict-item]
    if model:
        kwargs["model"] = model
    elif provider == "ollama":
        kwargs["model"] = DEFAULT_OLLAMA_MODEL
    return AIBrain(**kwargs)  # type: ignore[arg-type]


def _ollama_model_label(model_id: str) -> str:
    purpose = OLLAMA_MODEL_CHOICES.get(model_id, "")
    return f"{model_id} — {purpose}" if purpose else model_id


def _resolve_target_url(manual_url: str, deployed: Optional[dict[str, Any]]) -> str:
    if manual_url.strip():
        return manual_url.strip()
    if deployed:
        host_port = deployed.get("host_port")
        return f"http://127.0.0.1:{host_port}"
    raise ValueError("Provide a target URL/IP or deploy a lab container first.")


def _resolve_target_ip(manual_url: str, deployed: Optional[dict[str, Any]]) -> str:
    url = _resolve_target_url(manual_url, deployed)
    # Strip scheme/path for Mode C orchestrator.
    host = url.replace("https://", "").replace("http://", "").split("/")[0]
    return host.split(":")[0] if host else "127.0.0.1"


def _attack_type_for_run(mode: str, probes: list[str], metadata_hint: str) -> str:
    if metadata_hint.strip():
        return metadata_hint.strip()
    if mode == "B":
        if "sqli" in probes and len(probes) == 1:
            return "SQL Injection"
        if "cmdi" in probes and len(probes) == 1:
            return "Command Injection"
        if "lfi" in probes and len(probes) == 1:
            return "LFI"
        return "Command Injection"
    return ATTACK_TYPE_BY_MODE.get(mode, "Web Exploit")


def _synthesize_logs_from_emulator(emu_result: dict[str, Any]) -> list[str]:
    """Build synthetic access-style lines when Docker log capture is unavailable."""
    lines: list[str] = []
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for item in emu_result.get("outputs") or []:
        if not isinstance(item, dict):
            lines.append(f"{ts} {item}")
            continue
        url = item.get("url") or ""
        status = item.get("status_code")
        method = item.get("method") or "GET"
        family = item.get("family") or item.get("tool") or item.get("type") or "probe"
        payload = item.get("payload") or ""
        body_snip = (item.get("body") or item.get("output") or "")[:180]
        if url:
            lines.append(f"{ts} {method} {url} {status or '-'} family={family}")
        elif payload:
            lines.append(f"{ts} probe family={family} payload={payload} status={status}")
        else:
            lines.append(f"{ts} {family}: {body_snip or item}")
    if not lines:
        lines.append(f"{ts} emulator_run mode={emu_result.get('mode')} target={emu_result.get('target')}")
    return lines


def run_pipeline(
    *,
    provider: str,
    framework: str,
    mode: str,
    cve_id: str,
    target_url: str,
    attack_type: str,
    poc_script: str,
    exploit_params_raw: str,
    probes: list[str],
    baseline_sec: float,
    skip_docker_logs: bool,
    ollama_model: Optional[str] = None,
) -> dict[str, Any]:
    """Execute emulator → log delta → MITRE → rules → validation."""
    model = ollama_model if provider == "ollama" else None
    brain = _build_brain(provider, model=model)
    orchestrator = AgentOrchestrator(brain, mode=framework)  # type: ignore[arg-type]
    emulator = AttackEmulator(brain=brain, orchestrator=orchestrator)

    deployed = st.session_state.deployed_target
    container_id = (deployed or {}).get("container_id")
    collector = _get_log_collector()

    baseline_logs: list[str] = []
    attack_logs: list[str] = []
    log_source = "emulator_synthetic"

    if container_id and not skip_docker_logs:
        try:
            baseline_logs = collector.capture_baseline_logs(
                container_id, duration_sec=baseline_sec
            )
            log_source = "docker"
        except (LogCollectorError, Exception) as exc:
            st.warning(f"Baseline capture skipped: {exc}")

    # --- Emulation ---
    if mode == "A":
        params: Optional[dict[str, Any]] = None
        if exploit_params_raw.strip():
            try:
                params = json.loads(exploit_params_raw)
                if not isinstance(params, dict):
                    raise ValueError("exploit params must be a JSON object")
            except (json.JSONDecodeError, ValueError) as exc:
                raise EmulatorError(f"Invalid exploit_params JSON: {exc}") from exc
        emu_result = emulator.run_mode_a_poc(
            target_url,
            poc_script=poc_script.strip() or None,
            exploit_params=params,
            path="/",
        )
    elif mode == "B":
        emu_result = emulator.run_mode_b_synthetic(
            target_url,
            path="/",
            probes=probes or ["sqli", "cmdi", "lfi"],
        )
    else:
        target_ip = _resolve_target_ip(target_url, deployed)
        emu_result = emulator.run_mode_c_autonomous(
            target_ip,
            goal=f"Recon and signal collection for {cve_id or 'lab target'}",
        )

    # --- Attack logs / delta ---
    if container_id and not skip_docker_logs and log_source == "docker":
        try:
            attack_logs = collector.capture_attack_logs(container_id)
        except (LogCollectorError, Exception) as exc:
            st.warning(f"Attack log capture failed; synthesizing from emulator: {exc}")
            attack_logs = _synthesize_logs_from_emulator(emu_result)
            log_source = "emulator_synthetic"
    else:
        attack_logs = _synthesize_logs_from_emulator(emu_result)

    if log_source == "docker":
        delta = collector.calculate_log_delta(baseline_logs, attack_logs)
    else:
        # No meaningful baseline — treat all synthesized lines as delta.
        delta = collector.calculate_log_delta([], attack_logs)

    delta_lines: list[str] = list(delta.get("delta_lines") or [])
    if not delta_lines:
        delta_lines = attack_logs or _synthesize_logs_from_emulator(emu_result)
        delta["delta_lines"] = delta_lines
        delta["delta_count"] = len(delta_lines)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    log_path = write_log_delta_file(delta_lines, str(DEFAULT_LOG_PATH))

    # --- MITRE + Rules + Validation ---
    mitre = map_attack_to_mitre(attack_type, delta)
    rules = generate_multi_siem_rules(
        cve_id,
        delta,
        {
            "attack_type": attack_type,
            "title": f"{attack_type} detection for {cve_id or 'lab target'}",
            "mode": mode,
            "target": target_url,
            "iocs": delta.get("iocs") or {},
        },
        brain=brain,
    )
    validation = validate_sigma_rule_locally(rules["sigma"], log_path)

    return {
        "cve_id": (cve_id or "").strip().upper() or "LAB-UNKNOWN",
        "mode": mode,
        "provider": provider,
        "model": brain.model,
        "framework": framework,
        "target_url": target_url,
        "attack_type": attack_type,
        "container_id": container_id,
        "log_source": log_source,
        "emulator": emu_result,
        "baseline_logs": baseline_logs,
        "attack_logs": attack_logs,
        "delta": delta,
        "mitre": mitre,
        "rules": rules,
        "validation": validation,
        "log_path": log_path,
        "run_at": datetime.now(timezone.utc).isoformat(),
    }


def export_artifacts(result: dict[str, Any]) -> Path:
    """Write report artifacts under ./output/<cve>/."""
    cve = result.get("cve_id") or "LAB-UNKNOWN"
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in cve)
    out = OUTPUT_DIR / safe
    out.mkdir(parents=True, exist_ok=True)

    rules = result.get("rules") or {}
    (out / "sigma.yml").write_text(rules.get("sigma") or "", encoding="utf-8")
    (out / "rule.yaral").write_text(rules.get("yaral") or "", encoding="utf-8")
    (out / "rule.spl").write_text(rules.get("spl") or "", encoding="utf-8")
    (out / "rule.kql").write_text(rules.get("kql") or "", encoding="utf-8")
    (out / "mitre.json").write_text(
        json.dumps(result.get("mitre") or [], indent=2), encoding="utf-8"
    )
    (out / "validation.json").write_text(
        json.dumps(result.get("validation") or {}, indent=2), encoding="utf-8"
    )
    (out / "delta.json").write_text(
        json.dumps(result.get("delta") or {}, indent=2), encoding="utf-8"
    )
    (out / "emulator.json").write_text(
        json.dumps(result.get("emulator") or {}, indent=2, default=str),
        encoding="utf-8",
    )
    (out / "test_run.log").write_text(
        "\n".join((result.get("delta") or {}).get("delta_lines") or []) + "\n",
        encoding="utf-8",
    )
    report_md = _render_bug_report_markdown(result)
    (out / "bug_report.md").write_text(report_md, encoding="utf-8")
    return out


def _render_bug_report_markdown(result: dict[str, Any]) -> str:
    emu = result.get("emulator") or {}
    delta = result.get("delta") or {}
    mitre = result.get("mitre") or []
    tech_lines = "\n".join(
        f"- `{t.get('t_id')}` — {t.get('name')} ({t.get('tactic')})" for t in mitre
    )
    delta_block = "\n".join(delta.get("delta_lines") or []) or "(empty)"
    outputs = emu.get("outputs") or []
    term = json.dumps(outputs[:8], indent=2, default=str)
    return f"""# Bug Report — {result.get('cve_id')}

## Executive Summary
Authorized lab assessment in **Mode {result.get('mode')}** against `{result.get('target_url')}`
using AI provider `{result.get('provider')}` / framework `{result.get('framework')}`.
Attack vector classified as **{result.get('attack_type')}**.

## Technical Analysis
- Target status: `{emu.get('target_status')}`
- Emulator success: `{emu.get('success')}`
- Log source: `{result.get('log_source')}`
- Delta lines: `{delta.get('delta_count', len(delta.get('delta_lines') or []))}`

### MITRE ATT&CK
{tech_lines or '- (none)'}

## Step-by-Step PoC
1. Deploy lab target (or set manual URL).
2. Capture baseline telemetry.
3. Execute Mode {result.get('mode')} emulation.
4. Capture attack logs and compute delta.
5. Generate & validate multi-SIEM detections.

## Screenshots / Terminal Output
```json
{term}
```

## Isolated Log Delta
```
{delta_block}
```

## Remediation Guidance
- Patch / upgrade the affected component referenced by `{result.get('cve_id')}`.
- Enforce parameterized queries, input allow-lists, and disable dangerous sinks.
- Deploy the generated Sigma / YARA-L / SPL / KQL rules in monitor-then-block mode.
- Restrict container exposure to `sec_lab_net` only; never publish vulnerable labs publicly.
"""


def render_sidebar() -> dict[str, Any]:
    with st.sidebar:
        st.markdown("### ⚙️ Configuration")
        provider = st.selectbox(
            "Active AI Engine",
            options=["claude", "openai", "ollama"],
            index=2,
            help="Inference backend for Mode C planning and rule enrichment.",
        )

        ollama_model = DEFAULT_OLLAMA_MODEL
        if provider == "ollama":
            model_ids = list(OLLAMA_MODEL_CHOICES.keys())
            default_idx = (
                model_ids.index(DEFAULT_OLLAMA_MODEL)
                if DEFAULT_OLLAMA_MODEL in model_ids
                else 0
            )
            ollama_model = st.selectbox(
                "Ollama model",
                options=model_ids,
                index=default_idx,
                format_func=_ollama_model_label,
                help=(
                    "Local Ollama tag used for Mode C planning and rule enrichment. "
                    "Pull with `ollama pull <name>` if missing."
                ),
            )
            st.caption(
                f"Selected: `{ollama_model}` — "
                f"{OLLAMA_MODEL_CHOICES.get(ollama_model, '')}"
            )

        framework = st.selectbox(
            "Agentic Framework",
            options=["native", "langgraph", "crewai"],
            index=0,
            help="Orchestration backend for Mode C.",
        )

        with st.expander("📖 Project Documentation", expanded=False):
            st.caption(f"Source: `{FULL_GUIDE_PATH.relative_to(Path(__file__).resolve().parent)}`")
            # Keep sidebar readable; full guide is on the top-level Docs tab.
            preview = load_readme(FULL_GUIDE_PATH)
            st.markdown(preview[:4000] + ("\n\n_(See full Docs tab for complete guide.)_" if len(preview) > 4000 else ""))

        st.markdown("---")
        st.markdown("### 🐳 Lab Targets")
        image_label = st.selectbox("Image", options=list(LAB_IMAGES.keys()))
        image_meta = LAB_IMAGES[image_label]
        host_port = st.number_input(
            "Host port",
            min_value=1,
            max_value=65535,
            value=int(image_meta["host_port"]),
        )

        col_d, col_c = st.columns(2)
        with col_d:
            if st.button("Deploy", use_container_width=True):
                try:
                    lab = _get_lab_manager()
                    with st.spinner("Pulling/starting container…"):
                        info = lab.deploy_docker_target(
                            image_meta["image"],
                            port=int(image_meta["port"]),
                            host_port=int(host_port),
                            pull=True,
                        )
                    st.session_state.deployed_target = info
                    st.success(f"Deployed `{info.get('name')}`")
                except LabManagerError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Deploy failed: {exc}")
        with col_c:
            if st.button("Cleanup", use_container_width=True):
                try:
                    lab = _get_lab_manager()
                    removed = lab.cleanup_containers()
                    st.session_state.deployed_target = None
                    st.success(f"Removed {len(removed)} container(s)")
                except LabManagerError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Cleanup failed: {exc}")

        deployed = st.session_state.deployed_target
        if deployed:
            st.caption(
                f"Active: `{deployed.get('name')}` → "
                f"localhost:{deployed.get('host_port')} "
                f"({str(deployed.get('container_id', ''))[:12]})"
            )
        else:
            st.caption("No lab container deployed.")

        st.markdown("---")
        st.markdown("### 🎯 Execution Mode")
        mode_label = st.radio(
            "Mode",
            options=[
                "Mode A — PoC Execution",
                "Mode B — Synthetic Probes",
                "Mode C — Autonomous Pentest",
            ],
            index=1,
        )
        mode = {"Mode A — PoC Execution": "A", "Mode B — Synthetic Probes": "B", "Mode C — Autonomous Pentest": "C"}[
            mode_label
        ]

    return {
        "provider": provider,
        "ollama_model": ollama_model if provider == "ollama" else None,
        "framework": framework,
        "mode": mode,
        "image_meta": image_meta,
    }


def render_execution_form(cfg: dict[str, Any]) -> None:
    st.markdown(
        '<div class="main-header">Autonomous Detection Engine</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="sub-header">SIEM Rule Miner — emulate, isolate telemetry, map ATT&CK, mint multi-SIEM detections.</div>',
        unsafe_allow_html=True,
    )

    deployed = st.session_state.deployed_target
    default_url = (
        f"http://127.0.0.1:{deployed['host_port']}" if deployed else "http://127.0.0.1:8080"
    )

    with st.form("pipeline_form"):
        c1, c2 = st.columns(2)
        with c1:
            cve_id = st.text_input("CVE ID", value="CVE-2024-0000")
            target_url = st.text_input("Target URL / endpoint", value=default_url)
            attack_type = st.text_input(
                "Attack type (MITRE mapping hint)",
                value=cfg["image_meta"].get("attack_type", "Web Exploit"),
                help="e.g. Web Exploit, SQL Injection, Command Injection, LFI, SUID Escalation",
            )
        with c2:
            baseline_sec = st.number_input(
                "Baseline capture (sec)", min_value=0.0, max_value=60.0, value=3.0, step=1.0
            )
            skip_docker_logs = st.checkbox(
                "Skip Docker log capture (use emulator outputs)",
                value=deployed is None,
            )
            probes = st.multiselect(
                "Mode B probe families",
                options=["sqli", "cmdi", "lfi"],
                default=["sqli", "cmdi", "lfi"],
            )

        poc_script = ""
        exploit_params_raw = '{"id": "1\' OR \'1\'=\'1"}'
        if cfg["mode"] == "A":
            st.markdown("**Mode A options**")
            poc_script = st.text_input("PoC script path (optional)", value="")
            exploit_params_raw = st.text_area(
                "Exploit params JSON",
                value=exploit_params_raw,
                height=100,
            )

        submitted = st.form_submit_button(
            "▶ Run Detection Pipeline",
            type="primary",
            use_container_width=True,
        )

    if submitted:
        st.session_state.pipeline_error = None
        if not is_docker_running():
            st.error(
                "❌ Docker daemon is unavailable. Please start Docker Desktop "
                "on your machine to execute the detection pipeline."
            )
            st.stop()

        active_engine = str(cfg.get("provider") or "")
        ai_ready, ai_error = is_ai_engine_ready(active_engine)
        if not ai_ready:
            st.error(ai_error)
            st.stop()

        try:
            resolved = _resolve_target_url(target_url, deployed)
            atype = _attack_type_for_run(cfg["mode"], probes, attack_type)
            with st.spinner("Running pipeline (emulate → delta → MITRE → rules → validate)…"):
                result = run_pipeline(
                    provider=cfg["provider"],
                    framework=cfg["framework"],
                    mode=cfg["mode"],
                    cve_id=cve_id,
                    target_url=resolved,
                    attack_type=atype,
                    poc_script=poc_script,
                    exploit_params_raw=exploit_params_raw,
                    probes=list(probes),
                    baseline_sec=float(baseline_sec),
                    skip_docker_logs=bool(skip_docker_logs),
                    ollama_model=cfg.get("ollama_model"),
                )
            st.session_state.pipeline_result = result
            st.session_state.last_run_at = result["run_at"]
            model_note = f" / `{result.get('model')}`" if result.get("model") else ""
            st.success(
                f"Pipeline complete for **{result['cve_id']}** "
                f"({result.get('provider')}{model_note}) — "
                f"validation matched={result['validation'].get('matched')} "
                f"({result['validation'].get('match_count')} lines)"
            )
        except (EmulatorError, AIEngineError, ValueError, LabManagerError) as exc:
            st.session_state.pipeline_error = str(exc)
            st.error(str(exc))
        except Exception as exc:
            st.session_state.pipeline_error = f"{exc}\n{traceback.format_exc()}"
            st.error(f"Pipeline failed: {exc}")
            with st.expander("Traceback"):
                st.code(st.session_state.pipeline_error)


def render_report(result: dict[str, Any]) -> None:
    st.markdown("---")
    st.subheader(f"Report — {result.get('cve_id')}")
    meta_cols = st.columns(4)
    meta_cols[0].metric("Mode", result.get("mode", "-"))
    meta_cols[1].metric("Delta lines", (result.get("delta") or {}).get("delta_count", 0))
    meta_cols[2].metric("MITRE techs", len(result.get("mitre") or []))
    val = result.get("validation") or {}
    meta_cols[3].metric("Sigma matches", val.get("match_count", 0))

    tab_report, tab_rules, tab_mitre, tab_val = st.tabs(
        [
            "📖 Bug Report & PoC Walkthrough",
            "🛡️ Multi-SIEM Rule Workbench",
            "🎯 MITRE ATT&CK Matrix",
            "🧪 Local Validation & Replay",
        ]
    )

    with tab_report:
        _render_tab_bug_report(result)
    with tab_rules:
        _render_tab_rules(result)
    with tab_mitre:
        _render_tab_mitre(result)
    with tab_val:
        _render_tab_validation(result)


def _render_tab_bug_report(result: dict[str, Any]) -> None:
    emu = result.get("emulator") or {}
    delta = result.get("delta") or {}
    st.markdown('<div class="report-section">', unsafe_allow_html=True)

    st.markdown("### Executive Summary")
    model_label = f" (`{result.get('model')}`)" if result.get("model") else ""
    st.write(
        f"Authorized lab assessment in **Mode {result.get('mode')}** against "
        f"`{result.get('target_url')}` using **{result.get('provider')}**"
        f"{model_label} / "
        f"**{result.get('framework')}**. Classified attack vector: "
        f"**{result.get('attack_type')}** for `{result.get('cve_id')}`."
    )

    st.markdown("### Technical Analysis")
    c1, c2, c3 = st.columns(3)
    c1.write(f"**Target status:** `{emu.get('target_status')}`")
    c2.write(f"**Success:** `{emu.get('success')}`")
    c3.write(f"**Log source:** `{result.get('log_source')}`")
    st.write(
        f"Isolated **{delta.get('delta_count', 0)}** attack-correlated log lines "
        f"after removing baseline matches and healthcheck noise "
        f"(filtered noise: {delta.get('filtered_noise_count', 0)})."
    )

    st.markdown("### Step-by-Step PoC")
    st.markdown(
        f"""
1. Deploy vulnerable target on `sec_lab_net` (or bind to `{result.get('target_url')}`).
2. Capture baseline logs (idle window).
3. Execute **Mode {result.get('mode')}** via the attack emulator.
4. Capture post-attack logs and compute the log delta.
5. Map to MITRE ATT&CK and synthesize multi-SIEM rules.
6. Validate Sigma locally against `./output/test_run.log`.
"""
    )

    st.markdown("### Screenshots / Terminal Output")
    st.code(
        json.dumps((emu.get("outputs") or [])[:12], indent=2, default=str),
        language="json",
    )

    st.markdown("### Isolated Log Delta")
    delta_text = "\n".join(delta.get("delta_lines") or []) or "(empty delta)"
    st.code(delta_text, language="text")

    st.markdown("### Remediation Guidance")
    st.markdown(
        f"""
- Apply vendor patches for `{result.get('cve_id')}` and regenerate golden images.
- Harden input handling (parameterized queries, path canonicalization, command allow-lists).
- Deploy generated detections in **alert-only** mode first; tune false positives from lab noise.
- Keep vulnerable containers on the isolated `sec_lab_net` bridge; tear down with **Cleanup**.
"""
    )
    st.download_button(
        "Download bug report (Markdown)",
        data=_render_bug_report_markdown(result),
        file_name=f"{result.get('cve_id', 'report')}_bug_report.md",
        mime="text/markdown",
    )
    st.markdown("</div>", unsafe_allow_html=True)


def _render_tab_rules(result: dict[str, Any]) -> None:
    rules = result.get("rules") or {}
    panels = [
        ("Sigma (Universal YAML)", "sigma", "yaml", "sigma.yml"),
        ("Google SecOps YARA-L 2.0", "yaral", "yaml", "rule.yaral"),
        ("Splunk SPL", "spl", "sql", "rule.spl"),
        ("Microsoft Sentinel KQL", "kql", "sql", "rule.kql"),
    ]
    for title, key, lang, filename in panels:
        st.markdown(f"#### {title}")
        content = rules.get(key) or ""
        st.code(content, language=lang)
        st.download_button(
            label=f"Download {filename}",
            data=content,
            file_name=filename,
            mime="text/plain",
            key=f"dl_{key}",
        )


def _render_tab_mitre(result: dict[str, Any]) -> None:
    techniques = result.get("mitre") or result.get("rules", {}).get("mitre") or []
    if not techniques:
        st.info("No MITRE techniques mapped for this run.")
        return

    tactics = sorted({str(t.get("tactic", "unknown")) for t in techniques})
    st.markdown("**Tactics**")
    tactic_html = " ".join(
        f'<span class="badge badge-tactic">{t}</span>' for t in tactics
    )
    st.markdown(tactic_html, unsafe_allow_html=True)

    st.markdown("**Techniques**")
    tech_html = " ".join(
        f'<span class="badge badge-tech">{t.get("t_id")}</span>' for t in techniques
    )
    st.markdown(tech_html, unsafe_allow_html=True)

    st.markdown("#### Technique detail")
    for t in techniques:
        st.markdown(
            f"- **`{t.get('t_id')}`** — {t.get('name')}  \n"
            f"  Tactic: `{t.get('tactic')}`"
        )


def _render_tab_validation(result: dict[str, Any]) -> None:
    val = result.get("validation") or {}
    syntax_ok = bool(val.get("valid_syntax"))
    matched = bool(val.get("matched"))

    badge_syntax = (
        '<span class="badge badge-pass">SYNTAX PASS</span>'
        if syntax_ok
        else '<span class="badge badge-fail">SYNTAX FAIL</span>'
    )
    badge_match = (
        '<span class="badge badge-pass">MATCH PASS</span>'
        if matched
        else '<span class="badge badge-fail">MATCH FAIL</span>'
    )
    st.markdown(badge_syntax + " " + badge_match, unsafe_allow_html=True)

    c1, c2, c3 = st.columns(3)
    c1.metric("Match count", val.get("match_count", 0))
    c2.write(f"**Engine:** `{val.get('engine', 'n/a')}`")
    c3.write(f"**Log file:** `{val.get('log_file_path', result.get('log_path'))}`")

    if val.get("error_message"):
        st.error(val["error_message"])
    if val.get("backend_warning"):
        st.warning(val["backend_warning"])

    st.markdown("#### Matched lines")
    matched_lines = val.get("matched_lines") or []
    if matched_lines:
        st.code("\n".join(matched_lines), language="text")
    else:
        st.info("No lines matched the Sigma detection logic.")

    if st.button("📦 Export artifacts to ./output/", type="primary"):
        try:
            out_dir = export_artifacts(result)
            st.success(f"Exported artifacts to `{out_dir}`")
        except OSError as exc:
            st.error(f"Export failed: {exc}")


def load_readme(path: Path = FULL_GUIDE_PATH) -> str:
    """Load project documentation (defaults to ``docs/FULL_GUIDE.md``)."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        # Fall back to root README showcase if the full guide is missing.
        if path != README_PATH and README_PATH.is_file():
            return README_PATH.read_text(encoding="utf-8")
        return (
            f"# Documentation unavailable\n\n"
            f"`{path.name}` was not found at `{path}`.\n\n"
            "Add `docs/FULL_GUIDE.md` to enable the in-app user guide."
        )
    except OSError as exc:
        return f"# Documentation unavailable\n\nFailed to read documentation: `{exc}`"


def render_documentation_tab() -> None:
    """Render the full project guide from ``docs/FULL_GUIDE.md``."""
    st.markdown(
        '<div class="main-header">📖 Project Documentation</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="sub-header">User guide and architecture reference (loaded from docs/FULL_GUIDE.md).</div>',
        unsafe_allow_html=True,
    )
    st.caption(f"Source: `{FULL_GUIDE_PATH}`")
    st.markdown("---")
    st.markdown(load_readme(FULL_GUIDE_PATH), unsafe_allow_html=False)


def render_dashboard(cfg: dict[str, Any]) -> None:
    """Main execution dashboard: pipeline form + report tabs."""
    render_execution_form(cfg)

    result = st.session_state.pipeline_result
    if result:
        render_report(result)
    elif st.session_state.pipeline_error:
        st.warning("Fix the configuration error above, then re-run the pipeline.")
    else:
        st.info(
            "Configure the sidebar, deploy a lab target (optional), then run the detection pipeline."
        )


def main() -> None:
    st.set_page_config(
        page_title="Autonomous Detection Engine",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _init_state()
    _inject_css()
    cfg = render_sidebar()

    tab_dash, tab_docs = st.tabs(
        [
            "🚀 Execution Dashboard",
            "📖 Project Documentation",
        ]
    )
    with tab_dash:
        render_dashboard(cfg)
    with tab_docs:
        render_documentation_tab()


if __name__ == "__main__":
    main()
