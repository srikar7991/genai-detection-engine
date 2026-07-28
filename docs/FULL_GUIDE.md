# Autonomous Detection Engine & SIEM Rule Miner

Authorized-lab toolchain that **emulates attacks**, **isolates log deltas**, **maps MITRE ATT&CK**, and **mints multi-SIEM detection rules** (Sigma, YARA-L 2.0, Splunk SPL, Microsoft Sentinel KQL)—with local pySigma validation.

> **Scope:** Use only against isolated lab targets you own (for example containers on `sec_lab_net`). Do not point this engine at systems without explicit authorization.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         app.py (Streamlit)                       │
│         Sidebar config · Pipeline run · 4-panel report           │
└────────────┬───────────────────────────┬────────────────────────┘
             │                           │
   ┌─────────▼─────────┐       ┌─────────▼─────────┐
   │   lab_manager.py  │       │   ai_engine.py    │
   │ Docker targets on │       │ Claude / OpenAI / │
   │   sec_lab_net     │       │ Ollama (AIBrain)  │
   └─────────┬─────────┘       └─────────┬─────────┘
             │                           │
   ┌─────────▼───────────────────────────▼─────────┐
   │              emulator.py (Modes A/B/C)         │
   │  A PoC · B Synthetic probes · C Autonomous     │
   │         (AgentOrchestrator + AIBrain)          │
   └─────────────────────┬─────────────────────────┘
                         │
   ┌─────────────────────▼─────────────────────────┐
   │              log_collector.py                  │
   │  Baseline → Attack logs → Log Delta + IoCs     │
   └─────────────────────┬─────────────────────────┘
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
 mitre_mapper.py   rule_generator.py   rule_validator.py
 ATT&CK tags       Sigma/YARA-L/SPL/KQL  pySigma + fallback
```

| Module | Role |
|--------|------|
| `ai_engine.py` | Unified `AIBrain.query()` across Claude, OpenAI, Ollama |
| `agent_orchestrator.py` | Mode C loops (`native` / `langgraph` / `crewai` placeholders) |
| `lab_manager.py` | Deploy / cleanup vulnerable containers on `sec_lab_net` |
| `emulator.py` | Mode A PoC, Mode B synthetic probes, Mode C autonomous |
| `log_collector.py` | Baseline & attack capture; delta + IoC extraction |
| `mitre_mapper.py` | Attack type + log hints → MITRE technique IDs |
| `rule_generator.py` | Multi-SIEM rule synthesis (optionally AI-enriched) |
| `rule_validator.py` | Local Sigma syntax + match against `./output/test_run.log` |
| `app.py` | Operator UI and end-to-end pipeline orchestration |

---

## Quick start

```bash
cd genai-detection-engine
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Optional cloud / local LLM credentials
export ANTHROPIC_API_KEY=...
export OPENAI_API_KEY=...
# or: ollama serve && ollama pull llama3.2

# Docker Desktop (Apple Silicon) recommended for lab targets
streamlit run app.py
```

Open the URL Streamlit prints (typically `http://localhost:8501`).

---

## Operator guide (UI)

### Sidebar

1. **Active AI Engine** — `claude` | `openai` | `ollama`
2. **Agentic Framework** — `native` (implemented) | `langgraph` / `crewai` (placeholders with native fallback)
3. **Lab Targets** — Deploy DVWA or Juice Shop; **Cleanup** tears down labeled containers
4. **Execution Mode**
   - **Mode A** — PoC script and/or exploit parameter HTTP request
   - **Mode B** — Synthetic SQLi / CMDi / LFI probes
   - **Mode C** — Autonomous recon loop via `AgentOrchestrator`

### Main pipeline

1. Set **CVE ID**, **target URL**, and **attack type** hint.
2. Optionally adjust baseline window or skip Docker log capture (uses emulator-synthesized lines).
3. Click **Run Detection Pipeline**.

Pipeline order: **emulate → capture/delta → MITRE → rules → validate**.

### Report tabs (after a run)

| Tab | Contents |
|-----|----------|
| Bug Report & PoC | Executive summary, analysis, PoC steps, terminal JSON, delta, remediation |
| Multi-SIEM Workbench | Sigma YAML, YARA-L, SPL, KQL + downloads |
| MITRE ATT&CK Matrix | Tactic and technique badges |
| Local Validation & Replay | pySigma pass/fail, match count, export to `./output/` |

Use **Export artifacts** to write rules, MITRE JSON, validation, delta, and `bug_report.md` under `./output/<CVE>/`.

---

## Operational modes (detail)

### Mode A — PoC execution

- Optional local script path (argv includes target).
- Optional JSON exploit params sent as GET/POST to the target.

### Mode B — Synthetic probes

Lab-safe HTTP probes for SQLi, command injection, and LFI against intentionally vulnerable apps.

### Mode C — Autonomous pentest

`AIBrain` plans next actions (`port_scan`, `http_probe`, `finish`) from tool observations. Intended for container/VM IPs on the lab network.

---

## Log delta algorithm

1. Capture **baseline** during an idle window.
2. Run the emulator; capture **attack** logs.
3. Remove exact baseline string matches (timestamp-tolerant).
4. Filter healthcheck / routine noise.
5. Return `delta_lines` + IoCs (URIs, status codes, process hints, sqli/cmdi/lfi hints).

If Docker is unavailable, the UI synthesizes access-style lines from emulator outputs so rule mining and validation still work.

---

## Multi-SIEM outputs

| Key | Format |
|-----|--------|
| `sigma` | Universal Sigma YAML with `attack.*` / CVE tags |
| `yaral` | Google SecOps YARA-L 2.0 (UDM HTTP fields) |
| `spl` | Splunk SPL over access logs |
| `kql` | Microsoft Sentinel KQL (`W3CIISLog` / `CommonSecurityLog` / `AppServiceHTTPLogs`) |

Local validation evaluates Sigma selections against `./output/test_run.log` using pySigma for syntax and a field-agnostic matcher (with YAML fallback).

---

## Environment notes (macOS / Apple Silicon)

- Prefer **Docker Desktop** with VirtioFS for volume/log performance.
- Ollama default host: `http://127.0.0.1:11434`.
- Lab network name: `sec_lab_net` (bridge); containers labeled `genai-detection-engine.lab-target=true`.

---

## Project layout

```
genai-detection-engine/
├── app.py
├── ai_engine.py
├── agent_orchestrator.py
├── lab_manager.py
├── emulator.py
├── log_collector.py
├── mitre_mapper.py
├── rule_generator.py
├── rule_validator.py
├── requirements.txt
├── README.md                 # High-level project showcase
├── docs/
│   └── FULL_GUIDE.md         # Detailed setup & operator guide
└── output/                   # validation logs & exported artifacts
```

---

## Safety & ethics

- Lab-only: DVWA, Juice Shop, and similar intentional vulnerable images.
- Do not scan or exploit production or third-party systems.
- Treat generated PoCs and probe strings as detection-engineering telemetry generators, not offensive tooling for unauthorized use.
