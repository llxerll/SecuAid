"""AI 공통 인터페이스 — 에이전트는 어떤 AI(Claude·ChatGPT·Gemini)를 쓰든 같은 메서드만 부른다.

AI별 클래스는 `_generate()`(문장 한 번 생성, 필요하면 웹 검색 포함)와 `_probe()`(연결 확인)만 구현한다.
브리핑·즉답·법령 재확인·검색 목록·차트는 모두 이 기반 클래스가 같은 프롬프트로 만든다.

- chat / chat_json : 구어체 사실 해석·브리핑 문장(짧은 응답)
- quick_answer     : 웹 검색 + 200자 안팎 즉답 + 출처 3개
- search_agent     : 웹 검색 여러 번 + 근거가 붙은 긴 답변(법령 재확인)
- search_web       : 웹 검색 1회 — 결과 목록(제목·URL·한 줄 설명)
- visualize        : 외부 리소스 없는 단일 HTML 차트(iframe srcdoc 로 렌더)

키는 환경변수나 .env 에서만 읽는다. 코드·로그·응답에 키를 남기지 않는다.
키가 없으면 available=False 가 되어 상위 에이전트가 규칙 기반 모드로 내려간다.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

LOCAL_ENV = Path(__file__).resolve().parent.parent.parent / ".env"
_STATUS_CACHE: dict[tuple, tuple[float, dict]] = {}   # 인스턴스가 살아 있는 동안 연결 확인 결과 재사용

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


class AIError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None, code: str = "", retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable


class AIUnavailable(AIError):
    """키가 없거나 SDK가 없어 AI를 쓸 수 없는 상태(규칙 기반 모드로 전환)."""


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
            v = v.strip()
            if v[:1] in ('"', "'") and v[1:].find(v[0]) >= 0:
                v = v[1:1 + v[1:].find(v[0])]          # 따옴표 값은 그대로
            elif v.startswith("#"):
                v = ""                                 # 값 없이 주석만 있는 줄
            elif " #" in v or "\t#" in v:
                v = v.split("#", 1)[0].strip()         # 줄 끝 주석 제거
            values[k.strip()] = v
    for k in list(values):
        os.environ.setdefault(k, values[k])
    return values


def hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").removeprefix("www.")
    except ValueError:
        return ""


def ref(url: str, title: str = "", *, host: str = "", date: str = "", description: str = "") -> dict:
    return {"title": title or "", "url": url, "hostname": host or hostname(url), "date": date or "",
            "description": (description or "")[:240]}


@dataclass
class AIClient:
    """AI별 클래스가 상속한다. 클래스 변수로 이름·환경변수·화면 설명을 정한다."""

    provider: ClassVar[str] = ""          # claude | openai | gemini
    label: ClassVar[str] = ""             # 화면에 쓰는 이름
    company: ClassVar[str] = ""
    key_env: ClassVar[str] = ""           # 키 환경변수
    model_env: ClassVar[str] = ""         # 모델 환경변수
    default_model: ClassVar[str] = ""
    sdk_package: ClassVar[str] = ""
    api_name: ClassVar[str] = ""          # 화면 설명: 쓰는 API
    search_name: ClassVar[str] = ""       # 화면 설명: 웹 검색 방식
    key_url: ClassVar[str] = ""

    api_key: str = ""
    model: str = ""
    timeout: int = 90
    offline: bool = False
    fast_model: str = ""          # 짧은 문장(브리핑·사실 추출)용 저가 모델 — 비우면 model 과 같다
    calls: list[dict] = field(default_factory=list)
    _sdk: Any = field(default=None, repr=False)

    fast_model_env = ""           # 저가 모델을 바꾸는 환경 변수(예: CLAUDE_FAST_MODEL) — 빈 값이면 저가 모델을 쓰지 않는다
    default_fast_model = ""

    def __post_init__(self) -> None:
        self.model = self.model or self.default_model
        self.fast_model = self.fast_model or self.default_fast_model

    @classmethod
    def from_env(cls, model: str | None = None, timeout: int | None = None) -> "AIClient":
        load_env()
        key = os.environ.get(cls.key_env, "").strip()
        return cls(
            api_key=key,
            model=model or os.environ.get(cls.model_env, "") or cls.default_model,
            timeout=timeout or int(os.environ.get("AI_TIMEOUT", "90")),
            fast_model=os.environ.get(cls.fast_model_env, "").strip() if cls.fast_model_env else "",
            offline=not bool(key) or os.environ.get("AI_OFFLINE", "0") == "1",
        )

    @classmethod
    def info(cls) -> dict:
        """화면의 AI 선택·설명 창에 쓰는 정보(키 값은 넣지 않는다)."""
        return {"id": cls.provider, "label": cls.label, "company": cls.company, "key_env": cls.key_env,
                "model_env": cls.model_env, "fast_model_env": cls.fast_model_env,
                "default_fast_model": cls.default_fast_model, "default_model": cls.default_model, "api": cls.api_name,
                "search": cls.search_name, "sdk": cls.sdk_package, "key_url": cls.key_url}

    # ------------------------------------------------------------------ 기반
    @property
    def available(self) -> bool:
        return bool(self.api_key) and not self.offline

    def _require(self) -> None:
        if not self.available:
            raise AIUnavailable(f"{self.key_env}가 없습니다. .env에 키를 설정하면 {self.label}이(가) 켜집니다.")

    def _log_call(self, name: str, ok: bool, started: float, detail: str = "", usage: dict | None = None,
                  model: str = "") -> None:
        entry = {"api": name, "ok": ok, "ms": int((time.time() - started) * 1000), "detail": detail[:300]}
        if model and model != self.model:
            entry["model"] = model          # 저가 모델로 부른 호출 — 요금을 나눠 볼 수 있게 남긴다
        if usage:
            entry["usage"] = usage
        self.calls.append(entry)

    def _scrub(self, text: str) -> str:
        return text.replace(self.api_key, "***") if self.api_key else text

    def _generate(self, api_name: str, system: str, messages: list[dict], *, search: int = 0,
                  max_tokens: int = 1200, timeout: float = 30, long: bool = False,
                  model: str | None = None) -> tuple[str, list[dict]]:
        """문장 하나를 만들고 (본문, 출처 목록)을 돌려준다. search>0 이면 웹 검색을 최대 그 횟수만큼 허용한다.

        messages 는 role 이 user/assistant 인 {"role", "content"} 목록이다. long=True 는 긴 출력(차트 HTML).
        출처는 인용된 것을 먼저, 그다음 검색 결과 순서로 둔다. model 을 주면 그 모델로 부른다(기본 self.model).
        """
        raise NotImplementedError

    def _probe(self) -> bool:
        """토큰을 쓰지 않는 연결 확인(모델 정보 조회 등)."""
        raise NotImplementedError

    # ------------------------------------------------------------------ 1) 대화·문장
    def chat(self, messages: list[dict], *, temperature: float = 0.2, max_tokens: int = 2000, fast: bool = False,
             budget: float = 35) -> str:
        """짧은 문장 생성. system 역할은 system 지시로 옮긴다. temperature 는 호환용 인자다(각 AI 기본값 사용).

        fast=True 면 저가 모델(fast_model)로 부른다. 저가 모델이 실패하거나 빈 답(거절 등)을 주면 기본 모델로 한 번 더 부른다.
        budget 은 두 번을 합친 최대 대기 시간(초) — 서버리스 60초 한도 안에서 사실 추출(20)과 브리핑(35)이 이어 끝나게 한다.
        """
        del temperature
        system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system")
        convo = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") in ("user", "assistant")]
        started = time.time()
        budget = min(self.timeout, budget)
        if fast and self.fast_model and self.fast_model != self.model:
            try:
                text, _ = self._generate("chat", system, convo, max_tokens=max_tokens, timeout=budget * 0.45,
                                         model=self.fast_model)
                if text.strip():
                    return text
            except AIError as exc:
                if exc.status == 401:
                    raise
        left = max(1.0, budget - (time.time() - started))
        text, _ = self._generate("chat", system, convo, max_tokens=max_tokens, timeout=min(25, left))
        return text

    def chat_json(self, system: str, user: str, *, retries: int = 1, max_tokens: int = 600, fast: bool = False,
                  budget: float = 35) -> dict:
        """JSON 객체 하나만 받는다. 형식이 어긋나면 한 번 더 교정 요청한다."""
        messages = [{"role": "system", "content": system + "\n반드시 설명·코드펜스 없이 JSON 객체 하나만 출력한다."},
                    {"role": "user", "content": user}]
        last_raw = ""
        started = time.time()
        for i in range(retries + 1):
            left = budget - (time.time() - started)
            if i and left < 4:
                break
            raw = self.chat(messages, max_tokens=max_tokens, fast=fast, budget=left)
            last_raw = raw
            parsed = parse_json_loose(raw)
            if parsed is not None:
                return parsed
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": "위 응답은 JSON이 아닙니다. 설명·코드펜스 없이 JSON 객체만 다시 출력하세요."}]
        raise AIError(f"JSON 파싱 실패: {last_raw[:200]}")

    # ------------------------------------------------------------------ 2) 검색 결과 목록
    def search_web(self, query: str, *, lang: str = "ko", country: str = "KR",
                   max_results: int = 8, date_range: str | None = None) -> list[dict]:
        """웹 검색 1회 — 제목·URL·한 줄 설명 목록. lang·country·date_range 는 호환용 인자다."""
        del lang, country, date_range
        text, refs = self._generate("search_web", SEARCH_SYSTEM, [{"role": "user", "content": f"질의: {query}"}],
                                    search=1, max_tokens=1200, timeout=min(self.timeout, 30))
        notes: dict[str, str] = {}
        for line in text.splitlines():
            if "|" in line:
                url, desc = line.split("|", 1)
                notes[url.strip().strip("-• ").strip()] = desc.strip()
        refs = refs[:max(1, min(20, max_results))]
        for r in refs:
            r["description"] = notes.get(r["url"]) or r["description"]
        if not refs:  # 출처 메타데이터를 주지 않는 경우 — 본문의 URL 줄을 그대로 쓴다
            refs = [ref(u, host=hostname(u), description=d) for u, d in notes.items() if u.startswith("http")][:max_results]
        return refs

    # ------------------------------------------------------------------ 3) 근거 답변
    def search_agent(self, question: str, *, lang: str = "ko", mode: str = "general",
                     history: list[dict] | None = None) -> dict:
        """웹 검색 여러 번 + 근거가 붙은 답변. 서버리스 한도(60초) 안에서 끝나도록 50초까지만 기다린다."""
        del lang, mode
        messages = list(history or []) + [{"role": "user", "content": question}]
        text, refs = self._generate("search_agent", AGENT_SYSTEM, messages, search=4, max_tokens=3000,
                                    timeout=min(self.timeout, 50))
        return {"answer": text, "references": refs[:20], "chunks": []}

    # ------------------------------------------------------------------ 4) 즉답 가이드
    def quick_answer(self, question: str, *, history: list[dict] | None = None,
                     timeout: int | None = None) -> dict:
        """약 200자 즉답 + 출처 3개. 초동 가이드·질문 답변·'어떻게 하나요?' 용."""
        messages = list(history or []) + [{"role": "user", "content": question}]
        text, refs = self._generate("quick_answer", QUICK_SYSTEM, messages, search=2, max_tokens=1200,
                                    timeout=timeout or min(self.timeout, 30))
        return {"answer": text, "references": refs[:3]}

    # ------------------------------------------------------------------ 5) 시각화
    def visualize(self, query: str, *, is_search_context: bool = False, appearance: str = "light",
                  max_results: int | None = None, date_range: str | None = None,
                  timeout: int | None = None) -> dict:
        """자연어 요청을 외부 리소스 없는 단일 HTML 차트로. html 은 iframe srcdoc 에 그대로 넣는다."""
        del is_search_context, max_results, date_range
        theme = "라이트 테마" if appearance != "dark" else "다크 테마"
        text, _ = self._generate("visualization", VIZ_SYSTEM,
                                 [{"role": "user", "content": f"{theme}로 그려 주세요.\n\n{query}"}],
                                 max_tokens=12000, timeout=timeout or min(self.timeout, 55), long=True)
        html = extract_html(text)
        return {"ok": bool(html), "html": html,
                "theme": tag_text(html, r"<title[^>]*>(.*?)</title>"),
                "description": tag_text(html, r'<meta\s+name=["\']description["\']\s+content=["\'](.*?)["\']'),
                "resource_id": "", "references": []}

    # ------------------------------------------------------------------ 상태
    def status(self, *, probe: bool = False, quick: bool = False) -> dict:
        """연결 상태. 화면을 열 때마다 확인하지 않도록 결과를 5분 캐시한다(probe=True면 새로 측정).

        quick=True면 캐시가 없어도 외부 API를 부르지 않고 '키 설정 여부'만 바로 돌려준다.
        첫 화면(/api/health)이 서버리스 새 인스턴스마다 모델 조회(2~3초)를 기다리던 문제를 막는다.
        """
        cache_key = (self.provider, self.model, self.api_key[-6:] if self.api_key else "", self.offline)
        hit = _STATUS_CACHE.get(cache_key)
        if hit and not probe and time.time() - hit[0] < 300:
            return {**hit[1], "cached": True}
        if quick and not probe and self.available:
            return {"provider": self.provider, "label": self.label, "available": True, "ok": None,
                    "detail": "연결 확인 전", "model": self.model, "offline": False, "latency_ms": None}
        ok, detail, ms = False, "키 없음", None
        if self.available:
            started = time.time()
            try:
                ok = bool(self._probe())
                detail = "정상" if ok else "모델 정보 없음"
            except Exception as exc:  # noqa: BLE001 - 상태 표시용
                detail = self._scrub(str(exc)[:120])
            ms = int((time.time() - started) * 1000)
        result = {"provider": self.provider, "label": self.label, "available": self.available, "ok": ok,
                  "detail": detail, "model": self.model, "offline": self.offline or not self.api_key,
                  "latency_ms": ms}
        if self.available:
            _STATUS_CACHE[cache_key] = (time.time(), result)
        return result


def parse_json_loose(raw: str) -> dict | None:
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


def extract_html(text: str) -> str:
    """코드펜스나 앞뒤 설명이 섞여도 HTML 문서 부분만 꺼낸다."""
    m = re.search(r"(<!doctype html.*?</html>)", text or "", re.S | re.I) or \
        re.search(r"(<html.*?</html>)", text or "", re.S | re.I)
    return m.group(1).strip() if m else ""


def tag_text(html: str, pattern: str) -> str:
    m = re.search(pattern, html or "", re.S | re.I)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""
