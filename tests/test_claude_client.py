"""Claude 클라이언트 — 네트워크 없이 SDK 응답 객체로 파싱·출처 정리·pause_turn 이어 받기를 검증한다."""
from __future__ import annotations

import unittest

from anthropic.types import Message

from secuaid.claude import ClaudeClient, _extract_html, _parse_json_loose


def msg(content, stop="end_turn", searches=0):
    return Message.model_validate({
        "id": "msg_test", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5",
        "content": content, "stop_reason": stop, "stop_sequence": None,
        "usage": {"input_tokens": 100, "output_tokens": 20,
                  "server_tool_use": {"web_search_requests": searches, "web_fetch_requests": 0}},
    })


SEARCH_TURN = [
    {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "KISA 118"}},
    {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
        {"type": "web_search_result", "url": "https://www.boho.or.kr/a", "title": "보호나라", "encrypted_content": "x", "page_age": "2026-10-01"},
        {"type": "web_search_result", "url": "https://www.law.go.kr/b", "title": "정보통신망법", "encrypted_content": "y"},
    ]},
]
ANSWER = [{"type": "text", "text": "24시간 이내 신고합니다.", "citations": [
    {"type": "web_search_result_location", "url": "https://www.law.go.kr/b", "title": "정보통신망법",
     "cited_text": "침해사고 발생을 안 때부터 24시간", "encrypted_index": "e"}]}]


class FakeMessages:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def create(self, **kw):
        self.requests.append(kw)
        return self.responses.pop(0)


class FakeSDK:
    def __init__(self, responses):
        self.messages = FakeMessages(responses)

    def with_options(self, **kw):
        return self


def client(responses):
    c = ClaudeClient(api_key="sk-ant-test", offline=False)
    c._sdk = FakeSDK(responses)
    return c


class TestClaudeClient(unittest.TestCase):
    def test_quick_answer_cited_first(self):
        c = client([msg(SEARCH_TURN + ANSWER, searches=1)])
        res = c.quick_answer("침해사고 신고 기한?")
        self.assertEqual(res["answer"], "24시간 이내 신고합니다.")
        self.assertEqual(res["references"][0]["url"], "https://www.law.go.kr/b")   # 인용된 출처가 먼저
        self.assertEqual(res["references"][0]["hostname"], "law.go.kr")
        self.assertEqual(res["references"][1]["date"], "2026-10-01")
        req = c.sdk.messages.requests[0]
        self.assertEqual(req["model"], "claude-sonnet-5-5")
        self.assertEqual(req["tools"][0]["type"], "web_search_20260318")
        self.assertEqual(c.calls[-1]["usage"]["searches"], 1)

    def test_pause_turn_resumes_without_user_message(self):
        c = client([msg(SEARCH_TURN, stop="pause_turn"), msg(ANSWER)])
        res = c.search_agent("법령 확인")
        self.assertIn("24시간", res["answer"])
        urls = [r["url"] for r in res["references"]]
        self.assertIn("https://www.boho.or.kr/a", urls)       # 멈추기 전 검색 결과도 출처에 남는다
        second = c.sdk.messages.requests[1]["messages"]
        self.assertEqual([m["role"] for m in second], ["user", "assistant"])

    def test_chat_moves_system_and_disables_thinking(self):
        c = client([msg([{"type": "text", "text": "브리핑"}])])
        out = c.chat([{"role": "system", "content": "규칙"}, {"role": "user", "content": "상태"}])
        self.assertEqual(out, "브리핑")
        req = c.sdk.messages.requests[0]
        self.assertEqual(req["system"], "규칙")
        self.assertEqual(req["thinking"], {"type": "between_tools"})
        self.assertNotIn("temperature", req)
        self.assertTrue(all(m["role"] != "system" for m in req["messages"]))

    def test_search_web_descriptions(self):
        text = "https://www.boho.or.kr/a | KISA 신고 안내\n- https://www.law.go.kr/b | 법령 원문"
        c = client([msg(SEARCH_TURN + [{"type": "text", "text": text}])])
        res = c.search_web("KISA", max_results=5)
        self.assertEqual({r["url"]: r["description"] for r in res}["https://www.boho.or.kr/a"], "KISA 신고 안내")
        self.assertEqual(len(res), 2)

    def test_offline_unavailable(self):
        c = ClaudeClient(api_key="", offline=True)
        self.assertFalse(c.available)
        self.assertFalse(c.status()["available"])

    def test_helpers(self):
        self.assertEqual(_parse_json_loose('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(_parse_json_loose('결과: {"a": 2} 입니다'), {"a": 2})
        html = _extract_html("```html\n<!doctype html><html><head><title>t</title></head><body>x</body></html>\n```")
        self.assertTrue(html.startswith("<!doctype html>") and html.endswith("</html>"))


if __name__ == "__main__":
    unittest.main()
