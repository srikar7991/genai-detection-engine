# 🛡️ Autonomous Detection Engine & SIEM Rule Miner

Authorized-lab toolchain that emulates attacks, isolates log deltas, maps MITRE ATT&CK tactics, and mints multi-SIEM detection rules (Sigma, YARA-L 2.0, Splunk SPL, Microsoft Sentinel KQL)—with local pySigma validation.

---

## 🛠️ Core Engine Components

| Component | Functionality |
| :--- | :--- |
| **1. Lab Sandboxing** | Docker bridge isolation (`sec_lab_net`), Victim/Attacker container lifecycle management, and automatic volume cleanup. |
| **2. Dual-Mode Emulation** | **Mode A:** Public PoC execution.<br>**Mode B:** Synthetic CWE probing (Command Injection, LFI, SQLi). |
| **3. Vulnerable Box Ingestion** | **Mode C:** Ingests targets like DVWA/VulnHub, executes blind recon, exploitation, and PrivEsc over Syslog (UDP 514). |
| **4. Log Delta Engine** | Subtracts baseline activity from attack logs ($\text{Attack} - \text{Baseline} = \text{Delta}$) to isolate pure threat footprints. |
| **5. Multi-SIEM Generation** | Converts isolated deltas to universal Sigma rules, then auto-translates them to YARA-L 2.0, Splunk SPL, and Microsoft Sentinel KQL. |
| **6. Closed-Loop Validation** | Runs post-generation Atomic tests against target containers to verify alerts fire (`validation_report.json`). |
| **7. CI/CD & Documentation** | Auto-creates structured directories (`rules/exploit-available/CVE-XXXX/` or `rules/synthetic-probes/CVE-XXXX/`) with complete `README.md` writeups and `rules.txt`. |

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
