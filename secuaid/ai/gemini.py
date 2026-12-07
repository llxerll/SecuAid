"""Gemini(Google) — 공식 `google-genai` SDK의 generate_content + Google 검색 그라운딩(google_search).

- system_instruction 으로 지시를, contents 로 대화를 보낸다(assistant 역할은 model 로 바꾼다).
- Google 검색 그라운딩은 검색 횟수를 직접 제한하지 않는다(모델이 필요한 만큼 검색).
- 출처: grounding_metadata.grounding_chunks 의 web(uri·title·domain). uri 는 Google 의 리디렉트 주소일 수 있어
  화면에 보일 이름은 domain(없으면 title)을 쓴다.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from .base import AIClient, AIError, AIUnavailable, ref


@dataclass
class GeminiClient(AIClient):
    provider = "gemini"
    label = "Gemini"
    company = "Google"
    key_env = "GEMINI_API_KEY"
    model_env = "GEMINI_MODEL"
    default_model = "gemini-3.8-flash"
    sdk_package = "google-genai"
    api_name = "Gemini API generate_content"
    search_name = "Google 검색 그라운딩 google_search (grounding 출처)"
    key_url = "https://aistudio.google.com/apikey"

    @property
    def sdk(self):
        self._require()
        if self._sdk is None:
            try:
                from google import genai
            except ImportError as exc:  # pragma: no cover - requirements.txt 에 포함
                raise AIUnavailable("google-genai 패키지가 없습니다(pip install -r requirements.txt).") from exc
            self._sdk = genai.Client(api_key=self.api_key)
        return self._sdk

    def _generate(self, api_name, system, messages, *, search=0, max_tokens=1200, timeout=30, long=False):
        from google.genai import errors, types

        del long
        contents = [{"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                    for m in messages]
        config = types.GenerateContentConfig(
            system_instruction=system or None,
            # 생각(thinking) 토큰도 출력 한도에 들어간다 — 본문이 잘리지 않게 여유를 둔다.
            max_output_tokens=max_tokens * 2,
            tools=[types.Tool(google_search=types.GoogleSearch())] if search else None,
            http_options=types.HttpOptions(timeout=int(timeout * 1000)),
        )
        started = time.time()
        try:
            resp = self.sdk.models.generate_content(model=self.model, contents=contents, config=config)
        except errors.APIError as exc:
            code = getattr(exc, "code", None)
            hint = {400: "요청 또는 모델 이름을 확인하세요(GEMINI_MODEL).",
                    403: "API 키가 유효하지 않거나 권한이 없습니다(.env의 GEMINI_API_KEY 확인).",
                    429: "요청 한도 초과 — 잠시 후 다시 시도하세요."}.get(code, "")
            self._log_call(api_name, False, started, f"HTTP {code}")
            raise AIError(self._scrub(f"{code} {str(getattr(exc, 'message', '') or exc)[:240]} {hint}".strip()),
                          status=code, retryable=code in (429, 500, 502, 503, 504)) from exc
        except Exception as exc:  # noqa: BLE001 - 네트워크·시간 초과(httpx 계열)를 같은 오류로 바꾼다
            self._log_call(api_name, False, started, str(exc)[:120])
            raise AIError(self._scrub(f"네트워크 오류: {exc}"), retryable=True) from exc
        meta = getattr(resp, "usage_metadata", None)
        u = {"in": meta.prompt_token_count, "out": meta.candidates_token_count} if meta is not None else {}
        self._log_call(api_name, True, started, usage=u)
        return (resp.text or "").strip(), self._references(resp)

    @staticmethod
    def _references(resp) -> list[dict]:
        out: dict[str, dict] = {}
        for cand in (getattr(resp, "candidates", None) or [])[:1]:
            gm = getattr(cand, "grounding_metadata", None)
            for chunk in (getattr(gm, "grounding_chunks", None) or []):
                web = getattr(chunk, "web", None)
                if web is not None and web.uri and web.uri not in out:
                    host = web.domain or (web.title if web.title and "." in web.title else "")
                    out[web.uri] = ref(web.uri, web.title or host, host=host)
        return list(out.values())

    def _probe(self) -> bool:
        return bool(getattr(self.sdk.models.get(model=self.model), "name", ""))
