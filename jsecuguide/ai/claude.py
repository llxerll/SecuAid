"""Claude — 공식 `anthropic` SDK의 Messages API + 서버 쪽 웹 검색 도구(web_search_20260318).

- 기본 모델은 Sonnet 5.6. 사고를 끌 수 없는 세대라 effort low 로 줄이고 max_tokens 에 여유를 둔다.
- 보안사고 문의는 안전 분류기에 잘못 걸릴 수 있어, 거절되면 서버가 다른 모델로 이어 답하게 한다(fallbacks).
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
RETRY_STATUS = (429, 500, 502, 503, 504, 529)
THINK_ROOM = 4000
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_MODELS = ("claude-sonnet-5-6", "claude-sonnet-5-5", "claude-opus-5", "claude-fable-5")   # Haiku 는 지원하지 않는다
# 5.6 은 형식 지시를 그대로 따라 '링크·마크다운 없이'를 인용 금지로 읽을 수 있다 — 출처가 사라지지 않게 구분해 준다.
CITE_NOTE = " (형식 규칙은 사용자가 읽는 본문에 대한 것이다. 웹 검색으로 확인한 문장에는 검색 도구의 인용 기능으로 출처를 단다.)"
KR_LOCATION = {"type": "approximate", "country": "KR", "timezone": "Asia/Seoul"}


@dataclass
class ClaudeClient(AIClient):
    provider = "claude"
    label = "Claude"
    company = "Anthropic"
    key_env = "ANTHROPIC_API_KEY"
    model_env = "CLAUDE_MODEL"
    default_model = "claude-sonnet-5-6"
    fast_model_env = "CLAUDE_FAST_MODEL"
    default_fast_model = "claude-haiku-5-5"     # 브리핑·사실 추출 — 토큰 단가가 Sonnet 5.6의 1/20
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
        """사고 과정 설정 — 모델마다 받는 값이 다르다.

        5.6 세대(Sonnet·Opus)와 Opus 5.5 는 사고를 끌 수 없다(disabled·between_tools 모두 400) → 생략하고 effort low 로 줄인다.
        Sonnet 5.5 는 between_tools, Haiku 5.5 는 disabled 를 받는다.
        """
        if model.startswith("claude-sonnet-5-5"):
            return {"type": "between_tools"}
        if model.startswith("claude-haiku"):
            return {"type": "disabled"}
        return None

    def _generate(self, api_name, system, messages, *, search=0, max_tokens=1200, timeout=30, long=False, model=None):
        import anthropic

        sdk = self.sdk
        model = model or self.model
        params: dict[str, Any] = {"model": model, "max_tokens": max_tokens, "output_config": {"effort": "low"}}
        thinking = self._thinking(model)
        if thinking:
            params["thinking"] = thinking
        else:
            params["max_tokens"] += THINK_ROOM      # 사고 토큰도 max_tokens 에 든다 — 본문이 잘리지 않게 여유를 준다
        if model.startswith(FALLBACK_MODELS):
            params.update(betas=[FALLBACK_BETA], fallbacks="default")
        if system:
            params["system"] = system + (CITE_NOTE if search and api_name != "search_web" else "")
        if search:
            params["tools"] = [{"type": WEB_SEARCH_TYPE, "name": "web_search", "max_uses": search,
                                "user_location": KR_LOCATION}]
        convo: list[dict] = [{"role": m["role"], "content": m["content"]} for m in messages]
        started = time.time()
        deadline = started + float(timeout)
        blocks: list = []
        detail = ""
        totals = {"in": 0, "out": 0, "searches": 0}     # pause_turn 으로 이어 붙인 요청까지 모두 합친 사용량(요금 계산용)

        def fail(message: str, *, status=None, code="", retryable=False, log="") -> AIError:
            used = {k: v for k, v in totals.items() if v}
            self._log_call(api_name, False, started, log or message, usage=used or None, model=model)
            return AIError(self._scrub(message), status=status, code=code, retryable=retryable)

        try:
            for _ in range(4):
                resp = self._send(sdk, params, convo, deadline, long)
                blocks += list(resp.content)
                usage = getattr(resp, "usage", None)
                if usage is not None:
                    totals["in"] += usage.input_tokens or 0
                    totals["out"] += usage.output_tokens or 0
                    stu = getattr(usage, "server_tool_use", None)
                    totals["searches"] += (getattr(stu, "web_search_requests", 0) or 0) if stu is not None else 0
                if resp.stop_reason != "pause_turn":
                    break
                # 받은 응답을 고치지 않고 그대로 이어 붙인다 — 5.6 은 앞 대화가 바뀐 사고 블록을 400 으로 거절한다.
                convo.append({"role": "assistant", "content": resp.content})
                container = getattr(getattr(resp, "container", None), "id", None)
                if container:
                    params["container"] = container
        except anthropic.APIStatusError as exc:
            hint = {401: "API 키가 유효하지 않습니다(.env의 ANTHROPIC_API_KEY 확인).",
                    429: "요청 한도 초과 — 잠시 후 다시 시도하세요.",
                    529: "Claude 서버가 혼잡합니다 — 잠시 후 다시 시도하세요."}.get(exc.status_code, "")
            raise fail(f"{exc.status_code} {str(exc.message)[:240]} {hint}".strip(), status=exc.status_code,
                       retryable=exc.status_code in RETRY_STATUS, log=f"HTTP {exc.status_code}") from exc
        except anthropic.APITimeoutError as exc:
            raise fail(f"응답이 {timeout:.0f}초 안에 끝나지 않았습니다.", code="timeout", retryable=True) from exc
        except anthropic.APIConnectionError as exc:
            raise fail(f"네트워크 오류: {exc}", retryable=True) from exc
        if resp.stop_reason == "refusal":           # HTTP 200 이지만 답이 아니다 — 잘린 문장을 답으로 쓰지 않는다
            category = getattr(getattr(resp, "stop_details", None), "category", None) or "unknown"
            raise fail("안전 분류기가 이 요청의 답변을 멈췄습니다. 규칙 기반 안내를 이용하세요.",
                       code="refusal", log=f"refusal:{category}")
        text = self._final_text(blocks)
        if resp.stop_reason == "max_tokens":
            if not text:
                raise fail("답변이 길이 한도에서 잘려 본문이 없습니다.", code="max_tokens")
            detail = "max_tokens"
        elif model.startswith(FALLBACK_MODELS) and resp.model and not resp.model.startswith(model):
            detail = f"served_by:{resp.model}"      # 분류기 거절로 다른 모델이 대신 답함
        self._log_call(api_name, True, started, detail, usage={k: v for k, v in totals.items() if v or k != "searches"},
                       model=model)
        return text, self._references(blocks)

    @staticmethod
    def _send(sdk, params: dict, convo: list[dict], deadline: float, long: bool):
        """요청 한 번 — 전체 마감(deadline)을 넘기지 않는다.

        SDK 자동 재시도는 시간 초과도 다시 기다려 서버리스 60초 한도를 넘겼다(50초 × 2). 그래서 끄고,
        바로 실패한 혼잡·한도 오류(429·5xx·529)만 시간이 절반 넘게 남았을 때 한 번 다시 보낸다.
        """
        import anthropic
        total = deadline - time.time()
        for attempt in range(2):
            left = deadline - time.time()
            if left <= 0.5:
                raise anthropic.APITimeoutError(request=None)
            client = sdk.with_options(timeout=left, max_retries=0)
            api = client.beta.messages if "betas" in params else client.messages
            try:
                if not long:
                    return api.create(messages=convo, **params)
                with api.stream(messages=convo, **params) as s:
                    for _ in s:                     # 스트림의 timeout 은 조각마다라, 전체 시간은 직접 잰다
                        if time.time() > deadline:
                            raise anthropic.APITimeoutError(request=None)
                    return s.get_final_message()
            except anthropic.APIStatusError as exc:
                if attempt or exc.status_code not in RETRY_STATUS or deadline - time.time() < total / 2:
                    raise
                time.sleep(min(1.0, total / 20))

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
