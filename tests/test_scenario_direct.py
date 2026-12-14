"""예시 사건 직접 호출(defer=False) — 입력마다 AI를 기다리지 않고, 끝에 법령 재확인·브리핑을 한 번씩 병렬로."""
from __future__ import annotations

import time
import unittest

from jsecuguide import agent as agent_mod
from jsecuguide.agent import Agent
from tests.test_async_ai import FakeAI


class TestScenarioDirect(unittest.TestCase):
    def setUp(self):
        agent_mod._LAW_CACHE.clear()

    def test_ai_called_once_and_parallel(self):
        a = Agent(client=FakeAI())
        t0 = time.time()
        board = a.run_scenario("s4_ransomware")
        took = time.time() - t0
        names = [n for n, *_ in a.client.log]
        self.assertEqual(names.count("search_agent"), 1)     # 법령 재확인 한 번
        self.assertEqual(names.count("chat"), 1)             # 브리핑 한 번(입력 5건마다가 아님)
        law = next(x for x in a.client.log if x[0] == "search_agent")
        brief = next(x for x in a.client.log if x[0] == "chat")
        self.assertLess(max(law[1], brief[1]), min(law[2], brief[2]))   # 겹쳐서 실행
        self.assertLess(took, 1.5)
        self.assertTrue(a.case.law_checks)                   # 법령 결과가 사건에 붙는다
        self.assertIn("은행 연락이 먼저입니다.", board["reply"])  # 브리핑이 답변에 들어간다
        self.assertTrue(board["docs"])
        self.assertNotIn("pending", board)

    def test_same_judgement_as_screen_path(self):
        direct = Agent(client=FakeAI()).run_scenario("s4_ransomware")
        screen = Agent(client=FakeAI()).run_scenario("s4_ransomware", defer=True)
        self.assertEqual(direct["severity"], screen["severity"])
        self.assertEqual([x["key"] for x in direct["actions"]], [x["key"] for x in screen["actions"]])
        self.assertEqual(screen["pending"], ["law", "narrate"])


if __name__ == "__main__":
    unittest.main()
