"""민감정보 마스킹 — 모델·외부 API로 보내는 텍스트에서 개인정보를 토큰으로 치환한다.

플레이북 원칙: "민감정보를 밖으로 보내지 않는다. 원본 증거는 사용자 쪽에만 남긴다."
v0.2에는 마스킹이 아예 없었다(핵심 원칙 미구현).

- `Masker.mask(text)` → (마스킹된 텍스트, 매핑) : 같은 원본 값은 같은 토큰을 재사용한다.
- `Masker.unmask(text)` → 모델이 돌려준 문장의 토큰을 원래 값으로 복원한다.
- 매핑은 메모리에만 있고 디스크·로그에 쓰지 않는다.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field

# 순서가 중요하다: 더 구체적인 패턴(주민번호·카드·계좌)을 먼저 처리한다.
# 경계에 \b 를 쓰지 않는다 — 파이썬 정규식은 한글도 단어 문자로 보기 때문에 '110-123-456789로'처럼 조사가 붙으면
# \b 가 성립하지 않아 가려지지 않았다. 대신 앞뒤에 숫자·영문이 이어지는지만 본다.
_L, _R = r"(?<![\dA-Za-z])", r"(?!\d)"
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("이메일", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("주민등록번호", re.compile(_L + r"\d{6}[-\s]?[1-8]\d{6}" + _R)),               # 5~8 은 외국인등록번호
    ("카드번호", re.compile(_L + r"(?:\d{4}[-\s]?){3}\d{4}" + _R)),
    ("여권번호", re.compile(_L + r"[MSROD](?:\d{8}|\d{3}[A-Z]\d{4})(?![\dA-Za-z])")),
    ("운전면허번호", re.compile(_L + r"\d{2}-\d{2}-\d{6}-\d{2}" + _R)),
    ("전화번호", re.compile(r"(?<![\dA-Za-z-])(?:\+82[-.\s]?0?|0)\d{1,2}[-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d|-\d)")),
    ("계좌번호", re.compile(r"(?<![\dA-Za-z-])(?:\d{2,6}-\d{2,6}-\d{4,8}(?:-\d{1,3})?|\d{11,14})(?!\d|-\d)")),
    ("IP주소", re.compile(r"(?<![\dA-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")),
)

_TOKENS = {
    "주민등록번호": "주민번호",
    "카드번호": "카드번호",
    "여권번호": "여권번호",
    "운전면허번호": "면허번호",
    "계좌번호": "계좌번호",
    "전화번호": "전화번호",
    "이메일": "이메일",
    "IP주소": "IP",
}


@dataclass
class Masker:
    """가역 마스킹. 한 사건(session) 안에서 재사용한다."""

    keep_ip: bool = False
    _map: dict[str, str] = field(default_factory=dict)   # token -> 원본
    _reverse: dict[str, str] = field(default_factory=dict)  # 원본 -> token
    _compound: dict[str, str] = field(default_factory=dict)  # token@domain -> 원본
    _seq: dict[str, int] = field(default_factory=dict)
    # 브리핑·즉답·가이드가 한 마스커를 동시에 쓴다 — 번호가 겹치면 다른 사람 값으로 복원될 수 있어 잠근다.
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)

    def _token_for(self, kind: str, original: str) -> str:
        if original in self._reverse:
            return self._reverse[original]
        n = self._seq.get(kind, 0) + 1
        self._seq[kind] = n
        token = f"[{_TOKENS.get(kind, kind)}_{n}]"
        self._map[token] = original
        self._reverse[original] = token
        return token

    def mask(self, text: str) -> str:
        with self._lock:
            return self._mask(text)

    def _mask(self, text: str) -> str:
        if not text:
            return text
        out = text
        for kind, pattern in PATTERNS:
            if kind == "IP주소" and self.keep_ip:
                continue
            # 이메일은 도메인을 남겨 사칭 판별 단서를 보존한다.
            if kind == "이메일":
                def repl_email(m: re.Match[str]) -> str:
                    addr = m.group(0)
                    token = self._token_for("이메일", addr)
                    domain = addr.split("@", 1)[1]
                    self._compound[f"{token}@{domain}"] = addr
                    return f"{token}@{domain}"
                out = pattern.sub(repl_email, out)
            else:
                out = pattern.sub(lambda m, k=kind: self._token_for(k, m.group(0)), out)
        return out

    def unmask_data(self, value):
        """AI가 돌려준 JSON(사전·목록) 안의 문자열까지 모두 원래 값으로 되돌린다."""
        if isinstance(value, str):
            return self.unmask(value)
        if isinstance(value, dict):
            return {k: self.unmask_data(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.unmask_data(v) for v in value]
        return value

    def unmask(self, text: str) -> str:
        with self._lock:
            return self._unmask(text)

    def _unmask(self, text: str) -> str:
        if not text:
            return text
        out = text
        # 이메일은 '토큰@도메인' 합성형을 먼저 되돌린 뒤, 남은 토큰을 치환한다.
        for compound in sorted(self._compound, key=len, reverse=True):
            out = out.replace(compound, self._compound[compound])
        for token in sorted(self._map, key=len, reverse=True):
            out = out.replace(token, self._map[token])
        return out

    @property
    def kinds(self) -> list[str]:
        return sorted({t.strip("[]").rsplit("_", 1)[0] for t in self._map})
