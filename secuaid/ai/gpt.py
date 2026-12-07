"""ChatGPT(OpenAI) — 공식 `openai` SDK의 Responses API + 내장 웹 검색 도구(web_search).

- instructions 로 지시를, input 으로 대화를 보낸다. reasoning effort 는 low.
- 검색 횟수는 max_tool_calls 로 제한하고, 검색 출처 전체를 받으려고 web_search_call.action.sources 를 포함한다.
- 출처: 본문 인용(url_citation)을 먼저, 그다음 검색 출처 순서.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from .base import AIClient, AIError, AIUnavailable, ref

KR_LOCATION = {"type": "approximate", "country": "KR", "timezone": "Asia/Seoul"}


@dataclass
class OpenAIClient(AIClient):
    provider = "openai"
    label = "ChatGPT"
    company = "OpenAI"
    key_env = "OPENAI_API_KEY"
    model_env = "OPENAI_MODEL"
    default_model = "gpt-6.2-sol"
    sdk_package = "openai"
    api_name = "Responses API"
    search_name = "내장 웹 검색 도구 web_search (url_citation 인용)"
    key_url = "https://platform.openai.com/api-keys"

    @property
    def sdk(self):
        self._require()
        if self._sdk is None:
            try:
                import openai
            except ImportError as exc:  # pragma: no cover - requirements.txt 에 포함
                raise AIUnavailable("openai 패키지가 없습니다(pip install -r requirements.txt).") from exc
            self._sdk = openai.OpenAI(api_key=self.api_key, timeout=float(self.timeout), max_retries=1)
        return self._sdk

    def _generate(self, api_name, system, messages, *, search=0, max_tokens=1200, timeout=30, long=False):
        import openai

        del long
        # max_output_tokens 에는 추론 토큰도 들어간다 — 본문이 잘리지 않게 여유를 둔다.
        params: dict[str, Any] = {"model": self.model, "max_output_tokens": max_tokens * 2,
                                  "reasoning": {"effort": "low"},
                                  "input": [{"role": m["role"], "content": m["content"]} for m in messages]}
        if system:
            params["instructions"] = system
        if search:
            params["tools"] = [{"type": "web_search", "user_location": KR_LOCATION}]
            params["max_tool_calls"] = search
            params["include"] = ["web_search_call.action.sources"]
        started = time.time()
        try:
            resp = self.sdk.with_options(timeout=float(timeout)).responses.create(**params)
        except openai.APIStatusError as exc:
            hint = {401: "API 키가 유효하지 않습니다(.env의 OPENAI_API_KEY 확인).",
                    429: "요청 한도 초과 또는 크레딧 부족 — 잠시 후 다시 시도하세요."}.get(exc.status_code, "")
            self._log_call(api_name, False, started, f"HTTP {exc.status_code}")
            raise AIError(self._scrub(f"{exc.status_code} {str(exc.message)[:240]} {hint}".strip()),
                          status=exc.status_code, retryable=exc.status_code in (429, 500, 502, 503, 504)) from exc
        except (openai.APIConnectionError, openai.APITimeoutError) as exc:
            self._log_call(api_name, False, started, str(exc)[:120])
            raise AIError(f"네트워크 오류: {exc}", retryable=True) from exc
        usage = getattr(resp, "usage", None)
        u = {"in": usage.input_tokens, "out": usage.output_tokens} if usage is not None else {}
        searches = sum(1 for item in resp.output or [] if getattr(item, "type", "") == "web_search_call")
        if searches:
            u["searches"] = searches
        self._log_call(api_name, True, started, usage=u)
        return (resp.output_text or "").strip(), self._references(resp)

    @staticmethod
    def _references(resp) -> list[dict]:
        cited: dict[str, dict] = {}
        found: dict[str, dict] = {}
        for item in resp.output or []:
            t = getattr(item, "type", "")
            if t == "message":
                for part in getattr(item, "content", None) or []:
                    for a in getattr(part, "annotations", None) or []:
                        if getattr(a, "type", "") == "url_citation" and a.url not in cited:
                            cited[a.url] = ref(a.url, a.title or "")
            elif t == "web_search_call":
                for s in getattr(getattr(item, "action", None), "sources", None) or []:
                    url = getattr(s, "url", "")
                    if url and url not in found:
                        found[url] = ref(url)
        return list(cited.values()) + [r for u, r in found.items() if u not in cited]

    def _probe(self) -> bool:
        return bool(getattr(self.sdk.with_options(timeout=15.0).models.retrieve(self.model), "id", ""))
