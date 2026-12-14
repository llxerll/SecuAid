"""Claude — 공식 `anthropic` SDK의 Messages API + 서버 쪽 웹 검색 도구(web_search_20260318).

- 사고 과정은 끄고(thinking between_tools) effort low 로 짧게 답한다.
- 긴 출력(차트 HTML)은 스트리밍으로 받는다(요청 시간 초과 방지).
- 서버 쪽 검색 루프가 한도에 닿아 pause_turn 으로 멈추면 응답을 그대로 이어 붙여 다시 요청한다.
- 출처: 본문 인용(web_search_result_location)을 먼저, 그다음 검색 결과(web_search_result) 순서.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from .base import AIClient, AIError, AIUnavailable, ref

WEB_SEARCH_TYPE = "web_search_20260318"
KR_LOCATION = {"type": "approximate", "country": "KR", "timezone": "Asia/Seoul"}


@dataclass
class ClaudeClient(AIClient):
    provider = "claude"
    label = "Claude"
    company = "Anthropic"
    key_env = "ANTHROPIC_API_KEY"
    model_env = "CLAUDE_MODEL"
    default_model = "claude-sonnet-5-5"
    fast_model_env = "CLAUDE_FAST_MODEL"
    default_fast_model = "claude-haiku-5-5"     # 브리핑·사실 추출 — 토큰 단가가 Sonnet 5.5의 1/20
    sdk_package = "anthropic"
    api_name = "Messages API"
    search_name = "서버 웹 검색 도구 web_search (인용 포함)"
    key_url = "https://platform.claude.com"

    @property
    def sdk(self):
        self._require()
        if self._sdk is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - requirements.txt 에 포함
                raise AIUnavailable("anthropic 패키지가 없습니다(pip install -r requirements.txt).") from exc
            self._sdk = anthropic.Anthropic(api_key=self.api_key, timeout=float(self.timeout), max_retries=1)
        return self._sdk

    @staticmethod
    def _thinking(model: str) -> dict | None:
        """사고 과정 끄기 — 모델마다 받는 값이 다르다.

        Sonnet 5.5 는 between_tools 만 받고(disabled 는 400), Haiku 5.5 는 effort high 이하에서 disabled 를 받는다.
        그 밖의 모델(Opus 5.5 등)은 끌 수 없으므로 생략해 adaptive + effort low 로 둔다.
        """
        if model.startswith("claude-sonnet-5-5"):
            return {"type": "between_tools"}
        if model.startswith("claude-haiku"):
            return {"type": "disabled"}
        return None

    def _generate(self, api_name, system, messages, *, search=0, max_tokens=1200, timeout=30, long=False, model=None):
        import anthropic

        client = self.sdk.with_options(timeout=float(timeout))
        model = model or self.model
        params: dict[str, Any] = {"model": model, "max_tokens": max_tokens, "output_config": {"effort": "low"}}
        thinking = self._thinking(model)
        if thinking:
            params["thinking"] = thinking
        if system:
            params["system"] = system
        if search:
            params["tools"] = [{"type": WEB_SEARCH_TYPE, "name": "web_search", "max_uses": search,
                                "user_location": KR_LOCATION}]
        convo: list[dict] = [{"role": m["role"], "content": m["content"]} for m in messages]
        started = time.time()
        blocks: list = []
        totals = {"in": 0, "out": 0, "searches": 0}     # pause_turn 으로 이어 붙인 요청까지 모두 합친 사용량(요금 계산용)
        try:
            for _ in range(3):
                if long:
                    with client.messages.stream(messages=convo, **params) as s:
                        resp = s.get_final_message()
                else:
                    resp = client.messages.create(messages=convo, **params)
                blocks += list(resp.content)
                usage = getattr(resp, "usage", None)
                if usage is not None:
                    totals["in"] += usage.input_tokens or 0
                    totals["out"] += usage.output_tokens or 0
                    stu = getattr(usage, "server_tool_use", None)
                    totals["searches"] += (getattr(stu, "web_search_requests", 0) or 0) if stu is not None else 0
                if resp.stop_reason != "pause_turn":
                    break
                convo.append({"role": "assistant", "content": resp.content})
        except anthropic.APIStatusError as exc:
            hint = {401: "API 키가 유효하지 않습니다(.env의 ANTHROPIC_API_KEY 확인).",
                    429: "요청 한도 초과 — 잠시 후 다시 시도하세요.",
                    529: "Claude 서버가 혼잡합니다 — 잠시 후 다시 시도하세요."}.get(exc.status_code, "")
            self._log_call(api_name, False, started, f"HTTP {exc.status_code}", model=model)
            raise AIError(self._scrub(f"{exc.status_code} {str(exc.message)[:240]} {hint}".strip()),
                          status=exc.status_code, retryable=exc.status_code in (429, 500, 502, 503, 504, 529)) from exc
        except (anthropic.APIConnectionError, anthropic.APITimeoutError) as exc:
            self._log_call(api_name, False, started, str(exc)[:120], model=model)
            raise AIError(f"네트워크 오류: {exc}", retryable=True) from exc
        u = {k: v for k, v in totals.items() if v or k != "searches"}
        self._log_call(api_name, True, started, usage=u, model=model)
        text = self._final_text(blocks)
        return text, self._references(blocks)

    @staticmethod
    def _final_text(blocks: list) -> str:
        """마지막 검색 뒤의 본문만 — 검색 사이에 끼는 진행 문장('먼저 검색해 확인하겠습니다…')을 답변에서 뺀다."""
        last_tool = max((i for i, b in enumerate(blocks)
                         if getattr(b, "type", "") in ("server_tool_use", "web_search_tool_result")), default=-1)
        text = "".join(b.text for b in blocks[last_tool + 1:] if getattr(b, "type", "") == "text").strip()
        if not text:   # 검색 뒤에 본문이 없으면(드묾) 전체 본문
            text = "".join(b.text for b in blocks if getattr(b, "type", "") == "text").strip()
        return text

    @staticmethod
    def _references(blocks: list) -> list[dict]:
        cited: dict[str, dict] = {}
        found: dict[str, dict] = {}
        for b in blocks:
            t = getattr(b, "type", "")
            if t == "text":
                for c in getattr(b, "citations", None) or []:
                    if getattr(c, "type", "") == "web_search_result_location" and c.url not in cited:
                        cited[c.url] = ref(c.url, c.title or "", description=c.cited_text or "")
            elif t == "web_search_tool_result" and isinstance(getattr(b, "content", None), list):
                for r in b.content:
                    if getattr(r, "type", "") == "web_search_result" and r.url not in found:
                        found[r.url] = ref(r.url, r.title or "", date=r.page_age or "")
        out = []
        for url, item in cited.items():
            if url in found:
                item["date"] = found[url]["date"]
                item["title"] = item["title"] or found[url]["title"]
            out.append(item)
        return out + [r for u, r in found.items() if u not in cited]

    def _probe(self) -> bool:
        return bool(getattr(self.sdk.with_options(timeout=15.0).models.retrieve(self.model), "id", ""))
