"""Agent orchestration: decision/execution modes for autonomous pentest workflows."""

from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Optional

from ai_engine import AIBrain, AIEngineError

logger = logging.getLogger(__name__)

OrchestrationMode = Literal["native", "langgraph", "crewai"]

PENTEST_SYSTEM_PROMPT = """You are a security assessment planner for an isolated lab.
Given tool observations from reconnaissance on a single authorized target IP, choose the
next action. Respond with ONLY valid JSON (no markdown fences) using this schema:
{"action": "<tool_name>", "args": {"target_ip": "<ip>"}, "rationale": "<short reason>"}
Allowed actions: port_scan, http_probe, finish.
Use finish when you have enough signal for detection-rule mining or no safe next step."""

MAX_NATIVE_STEPS = 8


@dataclass
class PentestState:
    """Mutable state for Mode C pentest runs."""

    target_ip: str
    observations: list[dict[str, Any]] = field(default_factory=list)
    steps_taken: int = 0
    finished: bool = False
    summary: str = ""


class AgentOrchestrator:
    """
    Routes autonomous workflows through native loops or future graph/multi-agent backends.

    Execution tools are injectable; default handlers run lightweight lab-safe recon commands.
    """

    def __init__(
        self,
        brain: AIBrain,
        mode: OrchestrationMode = "native",
    ) -> None:
        """
        Args:
            brain: Shared ``AIBrain`` instance for planner decisions.
            mode: ``native`` (implemented), ``langgraph`` / ``crewai`` (placeholder dispatch).
        """
        self.brain = brain
        self.mode = mode
        self._tool_registry: dict[str, Callable[[str], dict[str, Any]]] = {
            "port_scan": self._tool_port_scan,
            "http_probe": self._tool_http_probe,
            "finish": self._tool_finish,
        }

    def run_mode_c_pentest(self, target_ip: str) -> dict[str, Any]:
        """
        Mode C: AI-guided pentest loop driven by tool execution observations.

        Dispatches to the configured orchestration mode; ``native`` runs a Python
        observe → plan → act loop using ``AIBrain.query``.

        Args:
            target_ip: Authorized lab target (container IP or host-mapped address).

        Returns:
            Result dict with target, mode, observations, summary, and status.
        """
        if not target_ip or not target_ip.strip():
            raise ValueError("target_ip must be non-empty")

        target_ip = target_ip.strip()
        if self.mode == "langgraph":
            return self._run_mode_c_langgraph(target_ip)
        if self.mode == "crewai":
            return self._run_mode_c_crewai(target_ip)
        return self._run_mode_c_native(target_ip)

    def _run_mode_c_native(self, target_ip: str) -> dict[str, Any]:
        state = PentestState(target_ip=target_ip)
        state.observations.append(
            {
                "tool": "bootstrap",
                "output": f"Authorized lab target: {target_ip}. Begin reconnaissance.",
            }
        )

        while state.steps_taken < MAX_NATIVE_STEPS and not state.finished:
            decision = self._plan_next_action(state)
            action = decision.get("action", "finish")
            args = decision.get("args") or {}
            rationale = decision.get("rationale", "")

            if action not in self._tool_registry:
                logger.warning("Unknown action %s; forcing finish", action)
                action = "finish"

            ip = str(args.get("target_ip") or target_ip)
            observation = self._tool_registry[action](ip)
            observation["planner_rationale"] = rationale
            state.observations.append(observation)
            state.steps_taken += 1

            if action == "finish":
                state.finished = True
                state.summary = str(observation.get("output", "Run completed."))

        if not state.finished:
            state.summary = "Step limit reached; partial observations collected."

        return {
            "target_ip": target_ip,
            "mode": "native",
            "status": "completed" if state.finished else "partial",
            "steps": state.steps_taken,
            "summary": state.summary,
            "observations": state.observations,
        }

    def _run_mode_c_langgraph(self, target_ip: str) -> dict[str, Any]:
        """
        Placeholder for a LangGraph state machine (nodes: plan, act, observe).

        Wire ``StateGraph`` with shared ``PentestState`` when langgraph is added to deps.
        """
        graph_spec = {
            "nodes": ["plan", "execute_tool", "observe", "should_continue"],
            "entry": "plan",
            "state_type": "PentestState",
        }
        logger.info("langgraph mode not fully wired; falling back to native loop")
        result = self._run_mode_c_native(target_ip)
        result["mode"] = "langgraph"
        result["graph_placeholder"] = graph_spec
        result["note"] = "LangGraph integration pending; executed via native fallback."
        return result

    def _run_mode_c_crewai(self, target_ip: str) -> dict[str, Any]:
        """
        Placeholder for CrewAI multi-agent roles (planner, operator, reporter).

        Define Agent/Task/Crew when crewai is added to project dependencies.
        """
        crew_spec = {
            "agents": ["recon_specialist", "exploit_analyst", "detection_engineer"],
            "tasks": ["enumerate", "validate_findings", "draft_detection_hints"],
            "process": "sequential",
        }
        logger.info("crewai mode not fully wired; falling back to native loop")
        result = self._run_mode_c_native(target_ip)
        result["mode"] = "crewai"
        result["crew_placeholder"] = crew_spec
        result["note"] = "CrewAI integration pending; executed via native fallback."
        return result

    def _plan_next_action(self, state: PentestState) -> dict[str, Any]:
        history = json.dumps(state.observations[-6:], indent=2)
        user_prompt = (
            f"Target IP: {state.target_ip}\n"
            f"Steps so far: {state.steps_taken}\n"
            f"Recent observations:\n{history}\n"
            "Choose the next JSON action."
        )
        try:
            raw = self.brain.query(PENTEST_SYSTEM_PROMPT, user_prompt)
        except AIEngineError as exc:
            logger.error("Planner LLM failed: %s", exc)
            return {
                "action": "finish",
                "args": {"target_ip": state.target_ip},
                "rationale": f"LLM unavailable: {exc}",
            }

        parsed = self._parse_json_decision(raw)
        if parsed is None:
            return {
                "action": "finish",
                "args": {"target_ip": state.target_ip},
                "rationale": "Could not parse planner JSON; stopping safely.",
            }
        return parsed

    @staticmethod
    def _parse_json_decision(raw: str) -> Optional[dict[str, Any]]:
        text = raw.strip()
        fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if fence:
            text = fence.group(1)
        else:
            start, end = text.find("{"), text.rfind("}")
            if start != -1 and end != -1:
                text = text[start : end + 1]
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict) or "action" not in data:
            return None
        return data

    @staticmethod
    def _tool_port_scan(target_ip: str) -> dict[str, Any]:
        cmd = ["nc", "-z", "-w", "2", target_ip, "80", "443", "8080", "3000"]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            open_ports = []
            if proc.returncode == 0:
                open_ports = [80, 443, 8080, 3000]
            output = (
                f"Port scan against {target_ip}: "
                f"exit={proc.returncode}, inferred_open={open_ports or 'none'}"
            )
        except FileNotFoundError:
            output = (
                f"Port scan skipped for {target_ip}: `nc` not installed; "
                "assume HTTP services on 80/8080/3000 for lab images."
            )
        except subprocess.TimeoutExpired:
            output = f"Port scan timed out for {target_ip}"

        return {"tool": "port_scan", "target_ip": target_ip, "output": output}

    @staticmethod
    def _tool_http_probe(target_ip: str) -> dict[str, Any]:
        import urllib.error
        import urllib.request

        findings: list[str] = []
        for port, scheme in ((80, "http"), (8080, "http"), (3000, "http"), (443, "https")):
            url = f"{scheme}://{target_ip}:{port}/"
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    findings.append(f"{url} -> HTTP {resp.status}")
            except urllib.error.HTTPError as exc:
                findings.append(f"{url} -> HTTP {exc.code}")
            except Exception as exc:
                findings.append(f"{url} -> unreachable ({exc.__class__.__name__})")

        output = "; ".join(findings) if findings else f"No HTTP response from {target_ip}"
        return {"tool": "http_probe", "target_ip": target_ip, "output": output}

    @staticmethod
    def _tool_finish(target_ip: str) -> dict[str, Any]:
        return {
            "tool": "finish",
            "target_ip": target_ip,
            "output": f"Assessment complete for {target_ip}. Observations ready for rule mining.",
        }
