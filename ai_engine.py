"""Unified LLM inference layer for the Autonomous Detection Engine."""

from __future__ import annotations

import os
from typing import Literal, Optional

ProviderName = Literal["claude", "openai", "ollama"]

DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"
DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-20250514"
DEFAULT_OPENAI_MODEL = "gpt-4o"
DEFAULT_OLLAMA_MODEL = "llama3.2:latest"

# Curated local models exposed by the Streamlit UI.
OLLAMA_MODEL_CHOICES: dict[str, str] = {
    "llama3.2:latest": "General SIEM & Threat Intel",
    "codellama:7b": "Code & Exploit Analysis",
}


class AIEngineError(Exception):
    """Base exception for AI engine failures."""


class MissingAPIKeyError(AIEngineError):
    """Raised when a cloud provider is selected without credentials."""


class OllamaUnavailableError(AIEngineError):
    """Raised when the local Ollama daemon cannot be reached."""


class AIBrain:
    """
    Abstracts inference across Anthropic, OpenAI, and local Ollama.

    Select a provider at construction time; all calls go through ``query``.
    """

    def __init__(
        self,
        provider: ProviderName = "claude",
        *,
        model: Optional[str] = None,
        ollama_host: str = DEFAULT_OLLAMA_HOST,
        anthropic_api_key: Optional[str] = None,
        openai_api_key: Optional[str] = None,
    ) -> None:
        """
        Args:
            provider: One of ``claude``, ``openai``, or ``ollama``.
            model: Override the default model for the chosen provider.
            ollama_host: Base URL for Ollama (default localhost:11434).
            anthropic_api_key: Anthropic key; falls back to ``ANTHROPIC_API_KEY``.
            openai_api_key: OpenAI key; falls back to ``OPENAI_API_KEY``.
        """
        self.provider = provider
        self.ollama_host = ollama_host.rstrip("/")
        self._anthropic_api_key = anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY")
        self._openai_api_key = openai_api_key or os.environ.get("OPENAI_API_KEY")

        if provider == "claude":
            self.model = model or DEFAULT_CLAUDE_MODEL
        elif provider == "openai":
            self.model = model or DEFAULT_OPENAI_MODEL
        elif provider == "ollama":
            self.model = model or DEFAULT_OLLAMA_MODEL
        else:
            raise ValueError(f"Unsupported provider: {provider!r}")

    def query(self, system_prompt: str, user_prompt: str) -> str:
        """
        Run a chat-style completion and return the assistant text.

        Args:
            system_prompt: Instructions and context for the model.
            user_prompt: The user turn content.

        Returns:
            Stripped assistant message text.

        Raises:
            MissingAPIKeyError: Cloud provider selected without API key.
            OllamaUnavailableError: Ollama host unreachable or misconfigured.
            AIEngineError: Provider API returned an error.
        """
        if not system_prompt.strip():
            raise ValueError("system_prompt must be non-empty")
        if not user_prompt.strip():
            raise ValueError("user_prompt must be non-empty")

        if self.provider == "claude":
            return self._query_claude(system_prompt, user_prompt)
        if self.provider == "openai":
            return self._query_openai(system_prompt, user_prompt)
        return self._query_ollama(system_prompt, user_prompt, model=self.model)

    def _query_claude(self, system_prompt: str, user_prompt: str) -> str:
        if not self._anthropic_api_key:
            raise MissingAPIKeyError(
                "Anthropic provider requires ANTHROPIC_API_KEY or anthropic_api_key."
            )
        try:
            import anthropic
        except ImportError as exc:
            raise AIEngineError("anthropic package is not installed.") from exc

        client = anthropic.Anthropic(api_key=self._anthropic_api_key)
        try:
            message = client.messages.create(
                model=self.model,
                max_tokens=4096,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except anthropic.APIError as exc:
            raise AIEngineError(f"Anthropic API error: {exc}") from exc

        parts = [
            block.text
            for block in message.content
            if getattr(block, "type", None) == "text"
        ]
        if not parts:
            raise AIEngineError("Anthropic returned no text content.")
        return "\n".join(parts).strip()

    def _query_openai(self, system_prompt: str, user_prompt: str) -> str:
        if not self._openai_api_key:
            raise MissingAPIKeyError(
                "OpenAI provider requires OPENAI_API_KEY or openai_api_key."
            )
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise AIEngineError("openai package is not installed.") from exc

        client = OpenAI(api_key=self._openai_api_key)
        try:
            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
        except Exception as exc:
            raise AIEngineError(f"OpenAI API error: {exc}") from exc

        choice = response.choices[0].message.content
        if not choice:
            raise AIEngineError("OpenAI returned empty content.")
        return choice.strip()

    def _query_ollama(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        model: Optional[str] = None,
    ) -> str:
        """
        Run a chat completion against a local Ollama daemon.

        Args:
            system_prompt: System instructions for the model.
            user_prompt: User turn content.
            model: Ollama model tag (e.g. ``llama3.2:latest``, ``codellama:7b``).
                Defaults to ``self.model`` or ``DEFAULT_OLLAMA_MODEL``.
        """
        selected_model = (model or self.model or DEFAULT_OLLAMA_MODEL).strip()
        if not selected_model:
            raise ValueError("Ollama model name must be non-empty")

        try:
            import ollama
        except ImportError as exc:
            raise AIEngineError("ollama package is not installed.") from exc

        client = ollama.Client(host=self.ollama_host)
        try:
            response = client.chat(
                model=selected_model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
        except ConnectionError as exc:
            raise OllamaUnavailableError(
                f"Cannot reach Ollama at {self.ollama_host}. "
                "Ensure the daemon is running (e.g. `ollama serve`)."
            ) from exc
        except Exception as exc:
            err = str(exc).lower()
            if "connect" in err or "refused" in err or "unreachable" in err:
                raise OllamaUnavailableError(
                    f"Cannot reach Ollama at {self.ollama_host}: {exc}"
                ) from exc
            raise AIEngineError(
                f"Ollama error (model={selected_model!r}): {exc}"
            ) from exc

        message = response.get("message") or {}
        content = message.get("content")
        if not content:
            raise AIEngineError(
                f"Ollama returned empty content for model={selected_model!r}."
            )
        return str(content).strip()
