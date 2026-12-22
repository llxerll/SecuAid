"""AI 클라이언트 3종(Claude·ChatGPT·Gemini) — 네트워크 없이 각 SDK의 실제 응답 타입으로 파싱·출처·선택을 검증한다."""
from __future__ import annotations

import os
import unittest
from unittest import mock

from anthropic.types import Message
from google.genai import types as gtypes
from openai.types.responses import Response

from jsecuguide.ai import PROVIDERS, ClaudeClient, GeminiClient, OpenAIClient, make_client, providers, resolve_provider
from jsecuguide.ai.base import AIError, extract_html, parse_json_loose


class Recorder:
    """SDK 클라이언트 흉내 — messages.create / responses.create / models.generate_content 를 모두 받아
    요청을 기록하고 준비한 응답을 차례로 돌려준다."""

    def __init__(self, replies):
        self._queue = list(replies)
        self.requests = []
        self.messages = self.responses = self.models = self.beta = self
        self.options = []

    def with_options(self, **kw):
        self.options.append(kw)
        return self

    def create(self, **kw):
        self.requests.append(kw)
        reply = self._queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    generate_content = create


def fake(cls, replies):
    c = cls(api_key="test-key-123456", offline=False)
    c._sdk = Recorder(replies)
    return c, c._sdk


# ---------------------------------------------------------------- Claude
def claude_msg(content, stop="end_turn", searches=0):
    return Message.model_validate({
        "id": "msg_test", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6",
        "content": content, "stop_reason": stop, "stop_sequence": None,
        "usage": {"input_tokens": 100, "output_tokens": 20,
                  "server_tool_use": {"web_search_requests": searches, "web_fetch_requests": 0}},
    })


C_SEARCH = [
    {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "KISA 118"}},
    {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
        {"type": "web_search_result", "url": "https://www.boho.or.kr/a", "title": "보호나라", "encrypted_content": "x", "page_age": "2026-10-01"},
        {"type": "web_search_result", "url": "https://www.law.go.kr/b", "title": "정보통신망법", "encrypted_content": "y"},
    ]},
]
C_ANSWER = [{"type": "text", "text": "24시간 이내 신고합니다.", "citations": [
    {"type": "web_search_result_location", "url": "https://www.law.go.kr/b", "title": "정보통신망법",
     "cited_text": "침해사고 발생을 안 때부터 24시간", "encrypted_index": "e"}]}]


# ---------------------------------------------------------------- OpenAI
def openai_resp(text, *, cites=(), sources=()):
    output = []
    if sources:
        output.append({"type": "web_search_call", "id": "ws_1", "status": "completed",
                       "action": {"type": "search", "query": "q", "sources": [{"type": "url", "url": u} for u in sources]}})
    output.append({"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                   "content": [{"type": "output_text", "text": text, "annotations": [
                       {"type": "url_citation", "url": u, "title": t, "start_index": 0, "end_index": 1} for u, t in cites]}]})
    return Response.model_validate({
        "id": "resp_1", "object": "response", "created_at": 0, "model": "gpt-6.2-sol", "output": output,
        "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
        "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
                  "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0},
                  "output_tokens_details": {"reasoning_tokens": 0}}})


# ---------------------------------------------------------------- Gemini
def gemini_resp(text, chunks=()):
    return gtypes.GenerateContentResponse.model_validate({
        "candidates": [{"content": {"role": "model", "parts": [{"text": text}]},
                        "grounding_metadata": {"grounding_chunks": [{"web": w} for w in chunks]}}],
        "usage_metadata": {"prompt_token_count": 10, "candidates_token_count": 3}})


class TestClaude(unittest.TestCase):
    def test_quick_answer_cited_first(self):
        c, rec = fake(ClaudeClient, [claude_msg(C_SEARCH + C_ANSWER, searches=1)])
        res = c.quick_answer("침해사고 신고 기한?")
        self.assertEqual(res["answer"], "24시간 이내 신고합니다.")
        self.assertEqual(res["references"][0]["url"], "https://www.law.go.kr/b")   # 인용된 출처가 먼저
        self.assertEqual(res["references"][0]["hostname"], "law.go.kr")
        self.assertEqual(res["references"][1]["date"], "2026-10-01")
        req = rec.requests[0]
        self.assertEqual(req["model"], "claude-sonnet-5-6")
        self.assertIn("인용 기능", req["system"])
        self.assertEqual(req["tools"][0]["type"], "web_search_20260318")
        self.assertEqual(req["tools"][0]["max_uses"], 2)
        self.assertEqual(c.calls[-1]["usage"]["searches"], 1)

    def test_pause_turn_resumes_without_user_message(self):
        c, rec = fake(ClaudeClient, [claude_msg(C_SEARCH, stop="pause_turn", searches=1), claude_msg(C_ANSWER)])
        res = c.search_agent("법령 확인")
        self.assertEqual(c.calls[-1]["usage"], {"in": 200, "out": 40, "searches": 1})   # 이어 붙인 요청까지 합산
        self.assertIn("24시간", res["answer"])
        self.assertIn("https://www.boho.or.kr/a", [r["url"] for r in res["references"]])  # 멈추기 전 결과도 출처로
        self.assertEqual([m["role"] for m in rec.requests[1]["messages"]], ["user", "assistant"])

    def test_chat_moves_system_and_leaves_thinking_room(self):
        c, rec = fake(ClaudeClient, [claude_msg([{"type": "text", "text": "브리핑"}])])
        self.assertEqual(c.chat([{"role": "system", "content": "규칙"}, {"role": "user", "content": "상태"}]), "브리핑")
        req = rec.requests[0]
        self.assertEqual(req["system"], "규칙")
        self.assertNotIn("thinking", req)                       # 5.6 은 disabled·between_tools 모두 400
        self.assertEqual(req["max_tokens"], 6000)
        self.assertEqual((req["betas"], req["fallbacks"]), (["server-side-fallback-2026-07-01"], "default"))
        self.assertNotIn("temperature", req)
        self.assertNotIn("tools", req)

    def test_pinned_sonnet_55_keeps_between_tools(self):
        c, rec = fake(ClaudeClient, [claude_msg([{"type": "text", "text": "답"}])])
        c.model = "claude-sonnet-5-5"
        c.chat([{"role": "user", "content": "x"}])
        self.assertEqual(rec.requests[0]["thinking"], {"type": "between_tools"})
        self.assertEqual(rec.requests[0]["max_tokens"], 2000)

    def test_refusal_and_empty_truncation_are_errors(self):
        partial = [{"type": "text", "text": "먼저 악성"}]
        for reply, code in ((claude_msg(partial, stop="refusal"), "refusal"), (claude_msg([], stop="max_tokens"), "max_tokens")):
            c, _ = fake(ClaudeClient, [reply])
            with self.assertRaises(AIError) as cm:
                c.quick_answer("x")
            self.assertEqual(cm.exception.code, code)
            self.assertFalse(c.calls[-1]["ok"])

    def test_overload_retried_once_but_timeout_is_not(self):
        import anthropic
        import httpx2
        req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
        busy = anthropic.APIStatusError("busy", response=httpx2.Response(529, request=req), body=None)
        c, rec = fake(ClaudeClient, [busy, claude_msg(C_ANSWER)])
        with mock.patch("jsecuguide.ai.claude.time.sleep"):
            self.assertIn("24시간", c.quick_answer("x")["answer"])
        self.assertEqual(len(rec.requests), 2)
        c, rec = fake(ClaudeClient, [anthropic.APITimeoutError(request=req)])
        with self.assertRaises(AIError) as cm:
            c.quick_answer("x")
        self.assertEqual((cm.exception.code, len(rec.requests)), ("timeout", 1))
        self.assertEqual(rec.options[0]["max_retries"], 0)

    def test_search_web_descriptions(self):
        text = "https://www.boho.or.kr/a | KISA 신고 안내\n- https://www.law.go.kr/b | 법령 원문"
        c, _ = fake(ClaudeClient, [claude_msg(C_SEARCH + [{"type": "text", "text": text}])])
        res = c.search_web("KISA", max_results=5)
        self.assertEqual({r["url"]: r["description"] for r in res}["https://www.boho.or.kr/a"], "KISA 신고 안내")


class TestOpenAI(unittest.TestCase):
    def test_quick_answer_citations_and_sources(self):
        c, rec = fake(OpenAIClient, [openai_resp("24시간 이내 신고합니다.", cites=[("https://www.law.go.kr/b", "정보통신망법")],
                                                  sources=["https://www.boho.or.kr/a", "https://www.law.go.kr/b"])])
        res = c.quick_answer("기한?")
        self.assertEqual(res["answer"], "24시간 이내 신고합니다.")
        self.assertEqual([r["url"] for r in res["references"]], ["https://www.law.go.kr/b", "https://www.boho.or.kr/a"])
        req = rec.requests[0]
        self.assertEqual(req["model"], "gpt-6.2-sol")
        self.assertEqual(req["tools"][0]["type"], "web_search")
        self.assertEqual(req["max_tool_calls"], 2)
        self.assertIn("web_search_call.action.sources", req["include"])
        self.assertTrue(req["instructions"].startswith("너는 한국"))
        self.assertEqual(c.calls[-1]["usage"]["searches"], 1)

    def test_chat_without_tools(self):
        c, rec = fake(OpenAIClient, [openai_resp('{"a": 1}')])
        self.assertEqual(c.chat_json("JSON만", "a=1"), {"a": 1})
        req = rec.requests[0]
        self.assertNotIn("tools", req)
        self.assertEqual(req["input"][0]["role"], "user")
        self.assertIn("JSON 객체 하나만", req["instructions"])


class TestGemini(unittest.TestCase):
    def test_grounding_references_use_domain(self):
        chunks = [{"uri": "https://vertexaisearch.cloud.google.com/r1", "title": "law.go.kr", "domain": "law.go.kr"},
                  {"uri": "https://vertexaisearch.cloud.google.com/r2", "title": "boho.or.kr"}]
        c, rec = fake(GeminiClient, [gemini_resp("24시간 이내 신고합니다.", chunks)])
        res = c.search_agent("기한?")
        self.assertEqual(res["answer"], "24시간 이내 신고합니다.")
        self.assertEqual([r["hostname"] for r in res["references"]], ["law.go.kr", "boho.or.kr"])
        req = rec.requests[0]
        self.assertEqual(req["model"], "gemini-3.8-flash")
        cfg = req["config"]
        self.assertTrue(cfg.tools and cfg.tools[0].google_search is not None)
        self.assertEqual(cfg.system_instruction[:6], "너는 한국 ")

    def test_assistant_role_becomes_model(self):
        c, rec = fake(GeminiClient, [gemini_resp("x")])
        c.chat([{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"}, {"role": "user", "content": "c"}])
        self.assertEqual([m["role"] for m in rec.requests[0]["contents"]], ["user", "model", "user"])
        self.assertIsNone(rec.requests[0]["config"].tools)

    def test_visualize_extracts_html(self):
        html = "```html\n<!doctype html><html><head><title>대응 차트</title></head><body>x</body></html>\n```"
        c, _ = fake(GeminiClient, [gemini_resp(html)])
        res = c.visualize("차트")
        self.assertTrue(res["ok"])
        self.assertEqual(res["theme"], "대응 차트")


class TestSelection(unittest.TestCase):
    def env(self, **kw):
        base = {k: "" for k in ("AI_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "AI_OFFLINE")}
        base.update(kw)
        return mock.patch.dict(os.environ, base)

    def test_order(self):
        with self.env():
            self.assertEqual(resolve_provider(), "claude")                    # 키 없음 → 기본(오프라인)
            self.assertFalse(make_client().available)
        with self.env(GEMINI_API_KEY="g"):
            self.assertEqual(resolve_provider(), "gemini")                    # 키가 있는 AI
        with self.env(GEMINI_API_KEY="g", AI_PROVIDER="openai"):
            self.assertEqual(resolve_provider(), "openai")                    # 환경변수 지정
            self.assertEqual(resolve_provider("chatgpt"), "openai")           # 별칭
            self.assertEqual(resolve_provider("gemini"), "gemini")            # 화면 선택이 우선
            self.assertEqual(resolve_provider("nope"), "openai")

    def test_providers_list_has_no_key_values(self):
        with self.env(OPENAI_API_KEY="sk-secret-value"):
            items = providers()
        self.assertEqual([p["id"] for p in items], list(PROVIDERS))
        self.assertEqual([p["configured"] for p in items], [False, True, False])
        self.assertNotIn("sk-secret-value", str(items))
        self.assertEqual({p["label"] for p in items}, {"Claude", "ChatGPT", "Gemini"})

    def test_offline_unavailable(self):
        for cls in PROVIDERS.values():
            c = cls(api_key="", offline=True)
            self.assertFalse(c.available)
            self.assertFalse(c.status()["available"])
            self.assertEqual(c.status()["label"], cls.label)


class TestHelpers(unittest.TestCase):
    def test_env_comments_are_not_keys(self):
        """빈 키 뒤 주석이 키 값으로 읽히면 '키 있음'으로 오판한다 — 주석은 버린다."""
        import tempfile
        from pathlib import Path
        from jsecuguide.ai.base import load_env
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".env"
            p.write_text('T_A=   # 설명\nT_B="x # y"\nT_C=abc  # z\nT_D=k#1\n', encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=False):
                for k in ("T_A", "T_B", "T_C", "T_D"):
                    os.environ.pop(k, None)
                v = load_env(p)
        self.assertEqual([v["T_A"], v["T_B"], v["T_C"], v["T_D"]], ["", "x # y", "abc", "k#1"])

    def test_helpers(self):
        self.assertEqual(parse_json_loose('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(parse_json_loose('결과: {"a": 2} 입니다'), {"a": 2})
        html = extract_html("```html\n<!doctype html><html><head><title>t</title></head><body>x</body></html>\n```")
        self.assertTrue(html.startswith("<!doctype html>") and html.endswith("</html>"))


if __name__ == "__main__":
    unittest.main()


class TestQuickStatus(unittest.TestCase):
    """첫 화면용 status(quick=True)는 외부 API를 부르지 않는다(v0.23)."""

    def test_quick_does_not_probe(self):
        from jsecuguide.ai import base as ai_base
        from jsecuguide.ai.claude import ClaudeClient
        c = ClaudeClient(api_key="sk-test-quick-000000", model="claude-sonnet-5-5")
        ai_base._STATUS_CACHE.clear()
        with mock.patch.object(ClaudeClient, "_probe", side_effect=AssertionError("probe 호출됨")):
            st = c.status(quick=True)
        self.assertTrue(st["available"])
        self.assertIsNone(st["ok"])
        self.assertIsNone(st["latency_ms"])

    def test_check_probes_once_then_caches(self):
        from jsecuguide.ai import base as ai_base
        from jsecuguide.ai.claude import ClaudeClient
        c = ClaudeClient(api_key="sk-test-check-111111", model="claude-sonnet-5-5")
        ai_base._STATUS_CACHE.clear()
        with mock.patch.object(ClaudeClient, "_probe", return_value=True) as pr:
            self.assertTrue(c.status()["ok"])
            st = c.status(quick=True)
        self.assertEqual(pr.call_count, 1)
        self.assertTrue(st["ok"])
        self.assertTrue(st.get("cached"))
