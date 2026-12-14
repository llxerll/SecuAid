"""비용 절감 — (1) 같은 질문의 웹 검색 즉답을 사건끼리 재사용, (2) 브리핑·사실 추출은 저가 모델(Haiku 5.5)로."""
from __future__ import annotations

import os
import unittest
from unittest import mock

from jsecuguide import agent as agent_mod
from jsecuguide import categories as cat_mod
from jsecuguide.agent import Agent
from jsecuguide.ai import ClaudeClient
from jsecuguide.ai.base import AIError

from .test_ai_clients import claude_msg, fake


class CountingAI(ClaudeClient):
    """quick_answer 호출 수를 세는 가짜(네트워크 없음)."""

    def __post_init__(self):
        super().__post_init__()
        self.n_quick = 0
        self.questions: list[str] = []

    def quick_answer(self, question, **kw):
        self.n_quick += 1
        self.questions.append(question)
        return {"answer": "1) 지급 보류 2) 은행 연락", "references": [{"url": "https://www.boho.or.kr/", "title": "보호나라"}]}

    def chat(self, messages, **kw):
        return "브리핑"


def new_agent():
    return Agent(client=CountingAI(api_key="k", offline=False))


class TestSharedQuickAnswerCache(unittest.TestCase):
    def setUp(self):
        agent_mod._QA_CACHE.clear()
        self.addCleanup(agent_mod._QA_CACHE.clear)
        env = mock.patch.dict(os.environ, {"QA_CACHE_HOURS": "720"})
        env.start()
        self.addCleanup(env.stop)

    def test_category_guide_reused_across_cases(self):
        cat = cat_mod.CATEGORIES[0]
        a, b = new_agent(), new_agent()
        first = a.quick_guide(cat)
        second = b.quick_guide(cat, force=True)        # 화면의 '다시 조회'도 공유 답을 쓴다
        self.assertEqual((a.client.n_quick, b.client.n_quick), (1, 0))
        self.assertEqual(first["status"], "live")
        self.assertNotIn("cached", first)
        self.assertTrue(second["cached"])
        self.assertEqual(second["answer"], first["answer"])
        self.assertEqual(second["checked_at"], first["checked_at"])      # 처음 확인한 시각을 그대로 보여 준다
        second["references"].append({"url": "x"})                       # 받은 쪽이 고쳐도 캐시는 그대로
        self.assertEqual(len(new_agent().quick_guide(cat)["references"]), 1)

    def test_howto_reused_for_same_action_and_category(self):
        a, b, c = new_agent(), new_agent(), new_agent()
        r1 = a.howto_from_ai("거래 은행에 지급정지 요청")
        r2 = b.howto_from_ai("거래 은행에 지급정지 요청")
        c.howto_from_ai("백업 장치 분리")                                 # 다른 할 일은 새로 묻는다
        self.assertEqual((a.client.n_quick, b.client.n_quick, c.client.n_quick), (1, 0, 1))
        self.assertTrue(r2["cached"])
        self.assertEqual(r2["answer"], r1["answer"])

    def test_howto_key_includes_category_context(self):
        a, b = new_agent(), new_agent()
        b.apply_category(cat_mod.CATEGORIES[0].id, guide=False)
        a.howto_from_ai("관리자 비밀번호 변경")
        b.howto_from_ai("관리자 비밀번호 변경")
        self.assertEqual((a.client.n_quick, b.client.n_quick), (1, 1))

    def test_ttl_zero_disables(self):
        with mock.patch.dict(os.environ, {"QA_CACHE_HOURS": "0"}):
            a, b = new_agent(), new_agent()
            a.howto_from_ai("로그 보관")
            b.howto_from_ai("로그 보관")
        self.assertEqual((a.client.n_quick, b.client.n_quick), (1, 1))
        self.assertEqual(agent_mod._QA_CACHE, {})

    def test_failed_answer_not_cached(self):
        class Failing(CountingAI):
            def quick_answer(self, question, **kw):
                self.n_quick += 1
                raise AIError("429", status=429, retryable=True)
        cat = cat_mod.CATEGORIES[0]
        bad = Agent(client=Failing(api_key="k", offline=False))
        self.assertEqual(bad.quick_guide(cat)["status"], "error")
        self.assertEqual(agent_mod._QA_CACHE, {})
        self.assertEqual(new_agent().quick_guide(cat)["status"], "live")

    def test_cache_size_is_bounded(self):
        with mock.patch.object(agent_mod, "_QA_CACHE_MAX", 20):
            a = new_agent()
            for i in range(50):
                a.howto_from_ai(f"할 일 {i}")
            self.assertLessEqual(len(agent_mod._QA_CACHE), 20)


class TestFastModel(unittest.TestCase):
    def test_default_fast_model_is_haiku(self):
        self.assertEqual(ClaudeClient(api_key="k").fast_model, "claude-haiku-5-5")
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k", "CLAUDE_FAST_MODEL": "claude-sonnet-5-5"}):
            self.assertEqual(ClaudeClient.from_env().fast_model, "claude-sonnet-5-5")

    def test_fast_chat_uses_haiku_with_thinking_disabled(self):
        c, rec = fake(ClaudeClient, [claude_msg([{"type": "text", "text": "브리핑"}])])
        self.assertEqual(c.chat([{"role": "system", "content": "규칙"}, {"role": "user", "content": "상태"}], fast=True), "브리핑")
        req = rec.requests[0]
        self.assertEqual(req["model"], "claude-haiku-5-5")
        self.assertEqual(req["thinking"], {"type": "disabled"})
        self.assertEqual(req["output_config"], {"effort": "low"})
        self.assertNotIn("temperature", req)
        self.assertEqual(c.calls[-1]["model"], "claude-haiku-5-5")        # 저가 호출은 기록에 모델을 남긴다

    def test_search_calls_stay_on_main_model(self):
        c, rec = fake(ClaudeClient, [claude_msg([{"type": "text", "text": "답"}])])
        c.quick_answer("기한?")
        self.assertEqual(rec.requests[0]["model"], "claude-sonnet-5-5")
        self.assertEqual(rec.requests[0]["thinking"], {"type": "between_tools"})
        self.assertNotIn("model", c.calls[-1])

    def test_empty_fast_answer_falls_back_to_main(self):
        refusal = claude_msg([], stop="refusal")
        c, rec = fake(ClaudeClient, [refusal, claude_msg([{"type": "text", "text": "본 모델 답"}])])
        self.assertEqual(c.chat([{"role": "user", "content": "x"}], fast=True), "본 모델 답")
        self.assertEqual([r["model"] for r in rec.requests], ["claude-haiku-5-5", "claude-sonnet-5-5"])

    def test_fast_error_falls_back_but_401_raises(self):
        def scripted(first_error):
            c = ClaudeClient(api_key="test-key-123456", offline=False)
            models = []

            def gen(api_name, system, messages, *, model=None, **kw):
                models.append(model or c.model)
                if model == c.fast_model:
                    raise first_error
                return "본 모델", []
            c._generate = gen
            return c, models

        c, models = scripted(AIError("404 model not found", status=404))
        self.assertEqual(c.chat([{"role": "user", "content": "x"}], fast=True), "본 모델")
        self.assertEqual(models, ["claude-haiku-5-5", "claude-sonnet-5-5"])
        c2, models2 = scripted(AIError("401", status=401))
        with self.assertRaises(AIError):
            c2.chat([{"role": "user", "content": "x"}], fast=True)
        self.assertEqual(models2, ["claude-haiku-5-5"])

    def test_same_model_skips_fast_path(self):
        c, rec = fake(ClaudeClient, [claude_msg([{"type": "text", "text": "a"}])])
        c.fast_model = c.model
        c.chat([{"role": "user", "content": "x"}], fast=True)
        self.assertEqual(len(rec.requests), 1)
        self.assertEqual(rec.requests[0]["model"], "claude-sonnet-5-5")

    def test_opus_main_model_omits_thinking(self):
        self.assertIsNone(ClaudeClient._thinking("claude-opus-5-5"))

    def test_narrate_and_facts_request_fast(self):
        seen = []

        class Spy(ClaudeClient):
            def chat(self, messages, **kw):
                seen.append(kw.get("fast"))
                return '{"affected_count": 10}' if "JSON" in messages[0]["content"] else "브리핑"

        a = Agent(client=Spy(api_key="k", offline=False))
        a.handle("거래처에서 계좌가 바뀌었다는 메일을 받았어요")
        self.assertTrue(seen and all(seen), seen)


if __name__ == "__main__":
    unittest.main()


class TestPlainBrief(unittest.TestCase):
    def test_markdown_removed(self):
        from jsecuguide.agent import _plain_text
        md = "## 랜섬웨어 대응 브리핑\n\n**지금 가장 급한 일은** 분리입니다.\n- 침해사고 신고: 지금\n1. 보존\n2) 신고\n\n\n끝."
        self.assertEqual(_plain_text(md), "랜섬웨어 대응 브리핑\n\n지금 가장 급한 일은 분리입니다.\n침해사고 신고: 지금\n보존\n신고\n\n끝.")

    def test_plain_text_unchanged_and_numbers_kept(self):
        from jsecuguide.agent import _plain_text
        t = "18,700,000원을 3시간 안에 - 은행에 요청하세요. 2026.9 개정 여부는 확인하세요."
        self.assertEqual(_plain_text(t), t)

    def test_narrate_output_is_plain(self):
        class MdAI(ClaudeClient):
            def chat(self, messages, **kw):
                if "JSON 객체 하나만" in messages[0]["content"]:
                    return "{}"
                return "## 브리핑\n**은행 연락**이 먼저입니다."
        a = Agent(client=MdAI(api_key="k", offline=False))
        a.handle("거래처에서 계좌가 바뀌었다는 메일을 받았어요")
        self.assertEqual(a.shown.get("brief"), "브리핑\n은행 연락이 먼저입니다.")
