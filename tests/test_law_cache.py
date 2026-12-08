"""법령 재확인 캐시 · 대화 한 줄 유형 추정(BEC 우선)."""
import os
import unittest
from unittest import mock

os.environ.setdefault("AI_OFFLINE", "1")

from jsecuguide import agent as agent_mod  # noqa: E402
from jsecuguide import categories as cat_mod  # noqa: E402
from jsecuguide.agent import Agent  # noqa: E402
from jsecuguide.ai import ClaudeClient  # noqa: E402


class FakeClaude(ClaudeClient):
    """search_agent · search_web 만 흉내 내고 호출 수를 센다."""

    def __post_init__(self):
        super().__post_init__()
        self.n_agent = 0

    def search_agent(self, question, **kw):
        self.n_agent += 1
        return {"answer": "정보통신망법 24시간, 개인정보 72시간", "references": [{"url": "https://www.law.go.kr/x", "title": "법"}]}

    def search_web(self, query, **kw):
        return [{"url": "https://www.boho.or.kr/", "title": "보호나라"}]


class TestLawCache(unittest.TestCase):
    def setUp(self):
        agent_mod._LAW_CACHE.clear()

    def _agent(self):
        return Agent(client=FakeClaude(api_key="k", offline=False))

    def test_second_case_reuses_result(self):
        a, b = self._agent(), self._agent()
        first = a.fetch_law_check()
        second = b.fetch_law_check()
        self.assertEqual(first["status"], "live")
        self.assertNotIn("cached", first)
        self.assertTrue(second["cached"])
        self.assertEqual(second["answer"], first["answer"])
        self.assertEqual((a.client.n_agent, b.client.n_agent), (1, 0))
        second["references"].append({"url": "x"})          # 받은 쪽이 고쳐도 캐시는 그대로
        self.assertEqual(len(self._agent().fetch_law_check()["references"]), 1)

    def test_ttl_zero_disables(self):
        with mock.patch.dict(os.environ, {"LAW_CACHE_HOURS": "0"}):
            a, b = self._agent(), self._agent()
            a.fetch_law_check()
            b.fetch_law_check()
        self.assertEqual((a.client.n_agent, b.client.n_agent), (1, 1))

    def test_offline_not_cached(self):
        Agent(client=ClaudeClient(api_key="", offline=True)).fetch_law_check()
        self.assertEqual(agent_mod._LAW_CACHE, {})


class TestGuessBec(unittest.TestCase):
    def test_account_change_beats_ato_keywords(self):
        t = ("거래처 경리 담당자가 어제 메일로 계좌 변경 안내 받았는데 맞냐고 물었어요. "
             "대표 메일 계정에 해외 로그인 기록이 있고 받은편지함 규칙이 생겼어요.")
        self.assertEqual(cat_mod.guess(t).id, "CAT01_BEC_ACCOUNT_CHANGE")

    def test_bec_with_ato_cues_sets_type(self):
        a = Agent(client=ClaudeClient(api_key="", offline=True))
        a.handle("거래처에서 계좌 변경 메일 받았냐고 전화가 왔고, 대표 메일에 해외 로그인 기록이 있어요")
        self.assertEqual(a.case.value("category"), "CAT01_BEC_ACCOUNT_CHANGE")
        self.assertEqual(a.case.value("incident_type"), "ato")        # 침해 신고 기한 판단에 필요
        b = Agent(client=ClaudeClient(api_key="", offline=True))
        b.handle("거래처에서 계좌 변경 메일 받았냐고 전화가 왔어요")
        self.assertIn(b.case.value("incident_type"), (None, "unknown"))   # 단서 없으면 BEC 하위 유형은 보류

    def test_plain_ato_stays_ato(self):
        self.assertEqual(cat_mod.guess("해외 로그인 알림이 오고 받은편지함 규칙이 생겼어요").id, "CAT02_MAIL_ACCOUNT_ATO")


if __name__ == "__main__":
    unittest.main()
