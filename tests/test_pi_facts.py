"""개인정보 유출 진술 읽기 — '3천 명분', '유출된 게 확인됐어요' 같은 일상 표현."""
import os
import unittest

os.environ.setdefault("AI_OFFLINE", "1")

from jsecuguide.agent import Agent  # noqa: E402
from jsecuguide.ai import make_client  # noqa: E402


def run(text: str) -> Agent:
    a = Agent(client=make_client())
    a.apply_category("CAT07_WEB_DB_LEAK", guide=False)
    a.handle(text)
    return a


class TestPersonalDataFacts(unittest.TestCase):
    def test_korean_units(self):
        self.assertEqual(run("고객 개인정보 3천 명분이 유출된 것 같아요").case.value("affected_count"), 3000)
        self.assertEqual(run("회원 1.2만 명 정보가 유출된 것 같아요").case.value("affected_count"), 12000)
        self.assertEqual(run("고객 1,300명분 개인정보가 털렸어요").case.value("affected_count"), 1300)

    def test_confirmed_phrasing_escalates(self):
        a = run("홈페이지 DB에서 고객 개인정보 3천 명분이 유출된 게 확인됐어요. 주민번호도 들어 있어요")
        self.assertEqual(a.case.value("personal_data_leak"), "confirmed")
        self.assertEqual(a.sev.name, "매우 높음")

    def test_hedged_stays_suspected(self):
        for t in ("고객 개인정보가 유출된 것 같아요", "개인정보 유출이 확인됐는지는 모르겠어요"):
            self.assertEqual(run(t).case.value("personal_data_leak"), "suspected", t)

    def test_escalate_hints_have_no_codes(self):
        import re
        a = run("고객 개인정보가 유출된 것 같아요")
        for line in a.sev.escalate_if:
            self.assertFalse(re.search(r"\bP[1-4]\b", line), line)


if __name__ == "__main__":
    unittest.main()
