# 🛡️ Autonomous Detection Engine & SIEM Rule Miner

An authorized-lab security automation framework that **emulates attack techniques**, **isolates noise-free log deltas**, **maps MITRE ATT&CK tactics**, and **mints multi-SIEM detection rules** (Sigma, Google SecOps YARA-L 2.0, Splunk SPL, and Microsoft Sentinel KQL)—complete with offline pySigma validation.

> **Lab use only.** Run exclusively against isolated targets you own (e.g. containers on `sec_lab_net`).

---

## 🏗️ System Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                           app.py (Streamlit UI)                          │
│           Sidebar Config  │  Pipeline Runner  │  4-Panel Report         │
└───────────────┬─────────────────────────────────────────┬───────────────┘
                │                                         │
        ┌───────▼──────────┐                      ┌───────▼──────────┐
        │  lab_manager.py  │                      │   ai_engine.py   │
        │  Docker Targets  │                      │  Claude / OpenAI │
        │  (sec_lab_net)   │                      │  Ollama AIBrain  │
        └───────┬──────────┘                      └───────┬──────────┘
                │                                         │
                └───────────────────┬─────────────────────┘
                                    │
                         ┌──────────▼──────────┐
                         │     emulator.py     │
                         │   Modes A / B / C   │
                         └──────────┬──────────┘
                                    │
                         ┌──────────▼──────────┐
                         │  log_collector.py   │
                         │ Syslog / stdout Delta│
                         └──────────┬──────────┘
                                    │
         ┌──────────────────────────┼──────────────────────────┐
         │                          │                          │
┌────────▼────────┐        ┌────────▼────────┐        ┌────────▼────────┐
│ mitre_mapper.py │        │rule_generator.py│        │rule_validator.py│
│  ATT&CK Badges  │        │ Sigma / YARA-L  │        │  pySigma Test   │
│                 │        │   SPL / KQL     │        │    Validation   │
└─────────────────┘        └─────────────────┘        └─────────────────┘
```

---

## ⚡ Capabilities at a Glance

| Capability | Description |
|------------|-------------|
| **Mode A** | Execute explicit PoC scripts / known exploit parameters |
| **Mode B** | Synthetic SQLi, command injection, and LFI probes |
| **Mode C** | Autonomous goal-oriented lab pentest via `AgentOrchestrator` |
| **Telemetry** | Baseline vs attack log capture with noise-filtered deltas |
| **ATT&CK** | Technique mapping (e.g. T1190, T1059.004, T1068) |
| **Multi-SIEM** | Sigma · YARA-L 2.0 · Splunk SPL · Sentinel KQL |
| **Validation** | Local pySigma syntax + match against `./output/test_run.log` |

---

## 🚀 Quick Start

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Requires **Docker Desktop** for lab targets and an AI backend (**Ollama**, OpenAI, or Anthropic). Full setup, operator UI walkthrough, and environment notes live in the guide below.

---

## 📖 Documentation

Detailed setup, usage, architecture notes, and safety guidance:

**→ [`docs/FULL_GUIDE.md`](docs/FULL_GUIDE.md)**

The Streamlit **Project Documentation** tab loads the same full guide in-app.
