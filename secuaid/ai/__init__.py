"""AI 선택 — Claude · ChatGPT · Gemini 중 하나를 골라 같은 인터페이스(AIClient)로 쓴다.

고르는 순서:
1) 요청이 정한 AI(화면의 AI 선택 → 요청 본문의 "ai")
2) 환경변수 AI_PROVIDER (claude | openai | gemini)
3) 키가 설정된 첫 AI (claude → openai → gemini)
4) 아무 키도 없으면 claude(오프라인 — 규칙 기반 모드)
"""
from __future__ import annotations

import os

from .base import AIClient, AIError, AIUnavailable, load_env
from .claude import ClaudeClient
from .gemini import GeminiClient
from .gpt import OpenAIClient

PROVIDERS: dict[str, type[AIClient]] = {"claude": ClaudeClient, "openai": OpenAIClient, "gemini": GeminiClient}
ALIASES = {"chatgpt": "openai", "gpt": "openai", "anthropic": "claude", "google": "gemini"}

__all__ = ["AIClient", "AIError", "AIUnavailable", "PROVIDERS", "load_env", "make_client", "providers",
           "resolve_provider", "ClaudeClient", "OpenAIClient", "GeminiClient"]


def _norm(name: str | None) -> str:
    name = (name or "").strip().lower()
    return ALIASES.get(name, name)


def resolve_provider(requested: str | None = None) -> str:
    load_env()
    for cand in (_norm(requested), _norm(os.environ.get("AI_PROVIDER"))):
        if cand in PROVIDERS:
            return cand
    for pid, cls in PROVIDERS.items():
        if os.environ.get(cls.key_env, "").strip():
            return pid
    return "claude"


def make_client(provider: str | None = None) -> AIClient:
    return PROVIDERS[resolve_provider(provider)].from_env()


def providers() -> list[dict]:
    """화면의 AI 선택 목록 — 키가 설정됐는지만 알려 주고 키 값은 넣지 않는다."""
    load_env()
    out = []
    for pid, cls in PROVIDERS.items():
        info = cls.info()
        info["model"] = os.environ.get(cls.model_env, "") or cls.default_model
        info["configured"] = bool(os.environ.get(cls.key_env, "").strip()) and os.environ.get("AI_OFFLINE", "0") != "1"
        out.append(info)
    return out
