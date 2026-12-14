"""법령 재확인 저장본 — 서버 새 인스턴스의 첫 호출도 검색(30초+)을 기다리지 않는다. 기한 숫자 읽기 회귀 포함."""
from __future__ import annotations

import os
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from jsecuguide import agent as agent_mod
from jsecuguide.agent import Agent, _hours_from
from jsecuguide.ai.claude import ClaudeClient
from tests.test_async_ai import FakeAI


class SnapshotOn(unittest.TestCase):
    def setUp(self):
        agent_mod._LAW_CACHE.clear()
        p = mock.patch.dict(os.environ, {"LAW_SNAPSHOT": "1"})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(agent_mod._LAW_CACHE.clear)


class TestSnapshot(SnapshotOn):
    def test_first_call_uses_snapshot_without_search(self):
        a = Agent(client=FakeAI())
        t0 = time.time()
        check = a.fetch_law_check()
        self.assertLess(time.time() - t0, 0.2)
        self.assertEqual([n for n, *_ in a.client.log], [])      # 검색 호출 없음
        self.assertEqual(check["status"], "live")
        self.assertTrue(check["snapshot"] and check["cached"])
        self.assertEqual(check["hours"], {"intrusion": 24, "pi": 72})
        self.assertEqual(check["drift"], [])
        self.assertTrue(check["references"])
        self.assertNotIn("확인하겠습니다", check["answer"][:80])

    def test_direct_scenario_only_waits_for_brief(self):
        a = Agent(client=FakeAI())
        a.run_scenario("s4_ransomware")
        self.assertEqual([n for n, *_ in a.client.log], ["chat"])
        self.assertTrue(a.case.law_checks[0]["snapshot"])

    def test_expired_snapshot_goes_live(self):
        with mock.patch.dict(os.environ, {"LAW_CACHE_HOURS": "0.0001"}):
            a = Agent(client=FakeAI())
            check = a.fetch_law_check()
        self.assertIn("search_agent", [n for n, *_ in a.client.log])
        self.assertNotIn("snapshot", check)

    def test_other_provider_goes_live(self):
        fake = FakeAI()
        fake.provider = "gpt"
        a = Agent(client=fake)
        a.fetch_law_check()
        self.assertIn("search_agent", [n for n, *_ in a.client.log])


class TestHoursParsing(unittest.TestCase):
    def test_mixed_paragraph_reads_each_law(self):
        # 운영에서 실제로 나온 문장 형태 — 예전 코드는 침해사고 기한을 72시간으로 읽었다.
        ans = ("개인정보 보호법의 72시간 기산점(알게 된 때)을 확인하겠습니다. 두 기한은 다릅니다. "
               "정보통신망법 제48조의3 침해사고 신고는 24시간, 개인정보 보호법 제34조 유출 통지·신고는 72시간입니다.\n"
               "**1. 정보통신망법 제48조의3: 24시간**")
        self.assertEqual(_hours_from(ans, "정보통신망"), 24)
        self.assertEqual(_hours_from(ans, "개인정보"), 72)

    def test_no_number_after_keyword(self):
        self.assertIsNone(_hours_from("정보통신망법 신고기한은 \"즉시\"로 적혀 있습니다.", "정보통신망"))


class TestFinalText(unittest.TestCase):
    def test_drops_progress_text_between_searches(self):
        blocks = [NS(type="text", text="먼저 검색해 확인하겠습니다."), NS(type="server_tool_use"),
                  NS(type="web_search_tool_result", content=[]), NS(type="text", text="결과를 더 보겠습니다."),
                  NS(type="server_tool_use"), NS(type="web_search_tool_result", content=[]),
                  NS(type="text", text="침해사고 신고는 24시간"), NS(type="text", text="입니다.")]
        self.assertEqual(ClaudeClient._final_text(blocks), "침해사고 신고는 24시간입니다.")

    def test_no_search(self):
        self.assertEqual(ClaudeClient._final_text([NS(type="text", text="답")]), "답")


if __name__ == "__main__":
    unittest.main()
