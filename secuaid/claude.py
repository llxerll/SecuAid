"""Claude API 클라이언트 — 공식 `anthropic` SDK로 Claude Sonnet 5.5 하나만 쓴다.

에이전트가 쓰는 다섯 가지 능력을 Claude Messages API 하나로 낸다.
- chat / chat_json : 구어체 사실 해석·브리핑 문장 (사고 과정 끔, 짧은 응답)
- quick_answer     : 웹 검색 도구(web_search) 1~2회 + 200자 안팎 즉답 + 출처 3개
- search_agent     : 웹 검색 도구 최대 4회 + 근거·인용이 있는 긴 답변(법령 재확인)
- search_web       : 웹 검색 도구 1회 — 결과 목록(제목·URL·한 줄 설명)만 돌려준다
- visualize        : 외부 리소스 없는 단일 HTML 차트를 직접 생성(iframe srcdoc 로 렌더)

키는 환경변수(ANTHROPIC_API_KEY)나 .env 에서만 읽는다. 코드·로그·응답에 키를 남기지 않는다.
키가 없으면 available=False 가 되어 상위 에이전트가 규칙 기반 모드로 내려간다.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_MODEL = "claude-sonnet-5-5"
LOCAL_ENV = Path(__file__).resolve().parent.parent / ".env"
_STATUS_CACHE: dict[tuple, tuple[float, dict]] = {}   # 인스턴스가 살아 있는 동안 연결 확인 결과 재사용

# 웹 검색 도구 — 동적 필터링이 들어간 최신 버전. 한국 기준 결과가 먼저 오도록 위치를 준다.
WEB_SEARCH_TYPE = "web_search_20260318"
KR_LOCATION = {"type": "approximate", "country": "KR", "timezone": "Asia/Seoul"}

QUICK_SYSTEM = (
    "너는 한국 중소기업의 보안사고 초동대응을 돕는 비서다. 필요하면 웹 검색으로 최신 공식 안내를 확인한 뒤, "
    "한국어로 200자 안팎(최대 3문장)으로만 답한다. 머리말·목록 기호·링크·마크다운 없이 본문만 쓴다. "
    "확실하지 않은 메뉴 이름·수치·법 조항은 단정하지 않는다."
)
AGENT_SYSTEM = (
    "너는 한국 법령·공공기관 안내를 확인하는 조사 비서다. 웹 검색으로 법제처·KISA·개인정보보호위원회 등 "
    "공식 출처를 우선 확인하고, 한국어로 근거와 함께 답한다. 확인한 사실과 추정을 구분하고, 조항 번호와 시간 기한은 "
    "검색 결과에 있는 것만 쓴다. 마크다운 제목 없이 짧은 문단으로 쓴다."
)
SEARCH_SYSTEM = (
    "너는 검색 도우미다. 주어진 질의로 웹 검색을 한 번 한 뒤, 쓸모 있는 결과마다 한 줄씩 "
    "'URL | 한국어 한 줄 설명(60자 이내)' 형식으로만 출력한다. 다른 말은 쓰지 않는다."
)
VIZ_SYSTEM = (
    "너는 보안사고 대응 차트를 그리는 프런트엔드 개발자다. 요청을 받으면 완전한 HTML 문서 하나만 출력한다. 규칙:\n"
    "1) 첫 줄은 <!doctype html>, 마지막은 </html>. 코드펜스·설명 문장을 앞뒤에 붙이지 않는다.\n"
    "2) 외부 리소스를 하나도 쓰지 않는다 — <script src>, <link>, @import, 웹폰트, 외부 이미지 금지. "
    "CSS는 <style> 안에, 도형은 HTML/CSS 또는 인라인 SVG로 그린다. 자바스크립트는 쓰지 않는다.\n"
    "3) 글꼴은 system-ui, 'Apple SD Gothic Neo', 'Malgun Gothic', sans-serif. 배경은 흰색 계열(라이트 테마).\n"
    "4) 폭 360px~1200px 에서 가로 스크롤 없이 보이게 한다(모바일에서는 세로로 쌓기).\n"
    "5) 본문은 한국어. 요청에 없는 법 조항·수치·기한을 만들지 않는다.\n"
    "6) 문서 크기는 20KB 이내로 간결하게 쓴다.\n"
    "7) <title>에 차트 제목을 넣고, <meta name=\"description\">에 한 줄 설명을 넣는다."
)


class ClaudeError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None, code: str = "", retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable


class ClaudeUnavailable(ClaudeError):
    """키가 없거나 SDK가 없어 Claude를 쓸 수 없는 상태(규칙 기반 모드로 전환)."""


def load_env(path: Path | None = None) -> dict[str, str]:
    """의존성 없는 .env 로더. 이미 있는 환경변수를 우선한다."""
    path = path or LOCAL_ENV
    values: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    for k in list(values):
        os.environ.setdefault(k, values[k])
    return values


def _hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").removeprefix("www.")
    except ValueError:
        return ""


@dataclass
class ClaudeClient:
    api_key: str = ""
    model: str = DEFAULT_MODEL
    timeout: int = 90
    offline: bool = False
    calls: list[dict] = field(default_factory=list)
    _sdk: Any = field(default=None, repr=False)

    @classmethod
    def from_env(cls, model: str | None = None, timeout: int | None = None) -> "ClaudeClient":
        load_env()
        key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        return cls(
            api_key=key,
            model=model or os.environ.get("CLAUDE_MODEL", DEFAULT_MODEL),
            timeout=timeout or int(os.environ.get("CLAUDE_TIMEOUT", "90")),
            offline=not bool(key) or os.environ.get("CLAUDE_OFFLINE", "0") == "1",
        )

    # ------------------------------------------------------------------ 기반
    @property
    def available(self) -> bool:
        return bool(self.api_key) and not self.offline

    @property
    def sdk(self):
        if not self.available:
            raise ClaudeUnavailable("ANTHROPIC_API_KEY가 없습니다. .env에 키를 설정하면 Claude가 켜집니다.")
        if self._sdk is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - requirements.txt 에 포함
                raise ClaudeUnavailable("anthropic 패키지가 없습니다(pip install -r requirements.txt).") from exc
            self._sdk = anthropic.Anthropic(api_key=self.api_key, timeout=float(self.timeout), max_retries=1)
        return self._sdk

    def _log_call(self, name: str, ok: bool, ms: int, detail: str = "", usage: dict | None = None) -> None:
        entry = {"api": name, "ok": ok, "ms": ms, "detail": detail[:300]}
        if usage:
            entry["usage"] = usage
        self.calls.append(entry)

    def _create(self, api_name: str, *, timeout: float | None = None, stream: bool = False, **params) -> Any:
        """messages.create 한 번(+ 서버 도구가 pause_turn 으로 멈추면 이어서). SDK 오류를 ClaudeError 로 바꾼다."""
        import anthropic

        client = self.sdk.with_options(timeout=float(timeout or self.timeout))
        params.setdefault("model", self.model)
        started = time.time()
        messages = list(params.pop("messages"))
        try:
            for _ in range(3):
                if stream:
                    with client.messages.stream(messages=messages, **params) as s:
                        resp = s.get_final_message()
                else:
                    resp = client.messages.create(messages=messages, **params)
                if resp.stop_reason != "pause_turn":
                    break
                # 서버 쪽 검색 루프가 한도에 닿으면 응답을 그대로 이어 붙여 다시 요청한다(사용자 메시지 추가 없음).
                messages.append({"role": "assistant", "content": resp.content})
        except anthropic.APIStatusError as exc:
            hint = {
                401: "API 키가 유효하지 않습니다(.env의 ANTHROPIC_API_KEY 확인).",
                403: "이 키로는 요청이 허용되지 않습니다.",
                429: "요청 한도 초과 — 잠시 후 다시 시도하세요.",
                529: "Claude 서버가 혼잡합니다 — 잠시 후 다시 시도하세요.",
            }.get(exc.status_code, "")
            msg = f"{exc.status_code} {str(exc.message)[:240]} {hint}".strip()
            if self.api_key:
                msg = msg.replace(self.api_key, "***")
            self._log_call(api_name, False, int((time.time() - started) * 1000), f"HTTP {exc.status_code}")
            raise ClaudeError(msg, status=exc.status_code,
                              retryable=exc.status_code in (429, 500, 502, 503, 504, 529)) from exc
        except (anthropic.APIConnectionError, anthropic.APITimeoutError) as exc:
            self._log_call(api_name, False, int((time.time() - started) * 1000), str(exc)[:120])
            raise ClaudeError(f"네트워크 오류: {exc}", retryable=True) from exc
        usage = getattr(resp, "usage", None)
        u = {}
        if usage is not None:
            u = {"in": usage.input_tokens, "out": usage.output_tokens}
            stu = getattr(usage, "server_tool_use", None)
            if stu is not None and getattr(stu, "web_search_requests", None):
                u["searches"] = stu.web_search_requests
        self._log_call(api_name, True, int((time.time() - started) * 1000), usage=u)
        resp._all_messages = messages  # pause_turn 으로 이어 받은 앞부분까지 출처를 모으기 위해 보관
        return resp

    @staticmethod
    def _text(resp) -> str:
        return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()

    @staticmethod
    def _references(resp, limit: int = 12) -> list[dict]:
        """인용된 출처를 먼저, 그다음 검색 결과 순서대로 — 중복 URL은 한 번만."""
        blocks = []
        for m in getattr(resp, "_all_messages", [])[1:]:
            if m.get("role") == "assistant" and isinstance(m.get("content"), list):
                blocks += m["content"]
        blocks += list(resp.content)
        cited: dict[str, dict] = {}
        found: dict[str, dict] = {}
        for b in blocks:
            t = getattr(b, "type", "")
            if t == "text":
                for c in getattr(b, "citations", None) or []:
                    if getattr(c, "type", "") == "web_search_result_location" and c.url not in cited:
                        cited[c.url] = {"title": c.title or "", "url": c.url, "hostname": _hostname(c.url),
                                        "date": "", "description": (c.cited_text or "")[:240]}
            elif t == "web_search_tool_result":
                content = getattr(b, "content", None)
                if isinstance(content, list):
                    for r in content:
                        if getattr(r, "type", "") == "web_search_result" and r.url not in found:
                            found[r.url] = {"title": r.title or "", "url": r.url, "hostname": _hostname(r.url),
                                            "date": r.page_age or "", "description": ""}
        out = []
        for url, ref in cited.items():
            if url in found:
                ref["date"] = found[url]["date"]
                ref["title"] = ref["title"] or found[url]["title"]
            out.append(ref)
        out += [r for u, r in found.items() if u not in cited]
        return out[:limit]

    @staticmethod
    def _search_tool(max_uses: int) -> dict:
        return {"type": WEB_SEARCH_TYPE, "name": "web_search", "max_uses": max_uses, "user_location": KR_LOCATION}

    # ------------------------------------------------------------------ 1) 대화·문장
    def chat(self, messages: list[dict], *, temperature: float = 0.2, max_tokens: int = 2000) -> str:
        """짧은 문장 생성. system 역할은 system 매개변수로 옮긴다. 사고 과정을 꺼서 지연·비용을 줄인다.

        temperature 는 이전 호출부와의 호환용 인자다(Sonnet 5.5 기본값을 그대로 쓴다).
        """
        del temperature
        system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system")
        convo = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") in ("user", "assistant")]
        params: dict[str, Any] = {"max_tokens": max_tokens, "messages": convo,
                                  "thinking": {"type": "between_tools"}, "output_config": {"effort": "low"}}
        if system:
            params["system"] = system
        resp = self._create("chat", timeout=min(self.timeout, 25), **params)
        return self._text(resp)

    def chat_json(self, system: str, user: str, *, retries: int = 1, max_tokens: int = 600) -> dict:
        """JSON 객체 하나만 받는다. 형식이 어긋나면 한 번 더 교정 요청한다."""
        messages = [{"role": "system", "content": system + "\n반드시 설명·코드펜스 없이 JSON 객체 하나만 출력한다."},
                    {"role": "user", "content": user}]
        last_raw = ""
        for _ in range(retries + 1):
            raw = self.chat(messages, max_tokens=max_tokens)
            last_raw = raw
            parsed = _parse_json_loose(raw)
            if parsed is not None:
                return parsed
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": "위 응답은 JSON이 아닙니다. 설명·코드펜스 없이 JSON 객체만 다시 출력하세요."}]
        raise ClaudeError(f"JSON 파싱 실패: {last_raw[:200]}")

    # ------------------------------------------------------------------ 2) 검색 결과 목록
    def search_web(self, query: str, *, lang: str = "ko", country: str = "KR",
                   max_results: int = 8, date_range: str | None = None) -> list[dict]:
        """웹 검색 1회 — 제목·URL·한 줄 설명 목록. lang·country·date_range 는 호환용 인자다."""
        del lang, country, date_range
        resp = self._create("search_web", timeout=min(self.timeout, 30), max_tokens=1200,
                            system=SEARCH_SYSTEM, tools=[self._search_tool(1)],
                            thinking={"type": "between_tools"}, output_config={"effort": "low"},
                            messages=[{"role": "user", "content": f"질의: {query}"}])
        notes = {}
        for line in self._text(resp).splitlines():
            if "|" in line:
                url, desc = line.split("|", 1)
                notes[url.strip().strip("-• ").strip()] = desc.strip()
        refs = self._references(resp, limit=max(1, min(20, max_results)))
        for r in refs:
            r["description"] = notes.get(r["url"]) or r["description"]
        return refs

    # ------------------------------------------------------------------ 3) 근거 답변
    def search_agent(self, question: str, *, lang: str = "ko", mode: str = "general",
                     history: list[dict] | None = None) -> dict:
        """웹 검색 최대 4회 + 인용이 붙은 답변. 서버리스 한도(60초) 안에서 끝나도록 50초까지만 기다린다."""
        del lang, mode
        messages = list(history or []) + [{"role": "user", "content": question}]
        resp = self._create("search_agent", timeout=min(self.timeout, 50), max_tokens=3000,
                            system=AGENT_SYSTEM, tools=[self._search_tool(4)],
                            output_config={"effort": "low"}, messages=messages)
        return {"answer": self._text(resp), "references": self._references(resp, limit=20), "chunks": []}

    # ------------------------------------------------------------------ 4) 즉답 가이드
    def quick_answer(self, question: str, *, history: list[dict] | None = None,
                     timeout: int | None = None) -> dict:
        """약 200자 즉답 + 출처 3개. 초동 가이드·질문 답변·'어떻게 하나요?' 용."""
        messages = list(history or []) + [{"role": "user", "content": question}]
        resp = self._create("quick_answer", timeout=timeout or min(self.timeout, 30), max_tokens=1200,
                            system=QUICK_SYSTEM, tools=[self._search_tool(2)],
                            thinking={"type": "between_tools"}, output_config={"effort": "low"},
                            messages=messages)
        return {"answer": self._text(resp), "references": self._references(resp, limit=3)}

    # ------------------------------------------------------------------ 5) 시각화
    def visualize(self, query: str, *, is_search_context: bool = False, appearance: str = "light",
                  max_results: int | None = None, date_range: str | None = None,
                  timeout: int | None = None) -> dict:
        """자연어 요청을 외부 리소스 없는 단일 HTML 차트로. html 은 iframe srcdoc 에 그대로 넣는다."""
        del is_search_context, max_results, date_range
        theme = "라이트 테마" if appearance != "dark" else "다크 테마"
        resp = self._create("visualization", timeout=timeout or min(self.timeout, 55), stream=True,
                            max_tokens=12000, system=VIZ_SYSTEM,
                            thinking={"type": "between_tools"}, output_config={"effort": "low"},
                            messages=[{"role": "user", "content": f"{theme}로 그려 주세요.\n\n{query}"}])
        html = _extract_html(self._text(resp))
        title = _tag_text(html, r"<title[^>]*>(.*?)</title>")
        desc = _tag_text(html, r'<meta\s+name=["\']description["\']\s+content=["\'](.*?)["\']')
        return {"ok": bool(html), "html": html, "theme": title, "description": desc,
                "resource_id": getattr(resp, "id", ""), "references": []}

    # ------------------------------------------------------------------ 상태
    def status(self, *, probe: bool = False) -> dict:
        """연결 상태. 화면을 열 때마다 확인하지 않도록 결과를 5분 캐시한다(probe=True면 새로 측정).

        확인은 모델 정보 조회(models.retrieve)로 한다 — 토큰을 쓰지 않는다.
        """
        cache_key = (self.model, self.api_key[-6:] if self.api_key else "", self.offline)
        hit = _STATUS_CACHE.get(cache_key)
        if hit and not probe and time.time() - hit[0] < 300:
            return {**hit[1], "cached": True}
        ok, detail, ms = False, "키 없음", None
        if self.available:
            started = time.time()
            try:
                info = self.sdk.with_options(timeout=15.0).models.retrieve(self.model)
                ok = bool(getattr(info, "id", ""))
                detail = "정상" if ok else "모델 정보 없음"
            except Exception as exc:  # noqa: BLE001 - 상태 표시용
                detail = str(exc)[:120].replace(self.api_key, "***")
            ms = int((time.time() - started) * 1000)
        result = {"available": self.available, "ok": ok, "detail": detail, "model": self.model,
                  "offline": self.offline or not self.api_key, "latency_ms": ms}
        if self.available:
            _STATUS_CACHE[cache_key] = (time.time(), result)
        return result


def _parse_json_loose(raw: str) -> dict | None:
    text = (raw or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if 0 <= start < end:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                return None
        return None


def _extract_html(text: str) -> str:
    """코드펜스나 앞뒤 설명이 섞여도 HTML 문서 부분만 꺼낸다."""
    m = re.search(r"(<!doctype html.*?</html>)", text or "", re.S | re.I) or \
        re.search(r"(<html.*?</html>)", text or "", re.S | re.I)
    return m.group(1).strip() if m else ""


def _tag_text(html: str, pattern: str) -> str:
    m = re.search(pattern, html or "", re.S | re.I)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""
