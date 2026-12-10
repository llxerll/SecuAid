"""이어지는 대화는 바뀐 것만 — 유형·심각도·할 일·유형별 즉답·AI 브리핑을 매번 되풀이하지 않는다."""
import os
import unittest

from jsecuguide.severity import label as severity_label

os.environ.setdefault("AI_OFFLINE", "1")

from jsecuguide import agent as agent_mod  # noqa: E402
from jsecuguide.agent import Agent  # noqa: E402
from jsecuguide.ai import ClaudeClient, make_client  # noqa: E402

FIRST = "오늘 아침 출근해보니 파일이 이상한 확장자로 바뀌고 열리지 않아요. 랜섬노트가 떠 있어요"


class TestFollowupReply(unittest.TestCase):
    def test_first_full_then_delta(self):
        a = Agent(client=make_client())
        r1 = a.handle(FIRST)["reply"]
        for tag in ("[유형]", "[심각도]", "[지금 할 일]"):
            self.assertIn(tag, r1)
        r2 = a.handle("백업은 없어요")["reply"]
        self.assertIn("[처리]", r2)
        for tag in ("[유형]", "[심각도]", "[지금 할 일]", "[판별]"):
            self.assertNotIn(tag, r2)

    def test_new_deadline_shown(self):
        a = Agent(client=make_client())
        a.handle(FIRST)
        r = a.handle("고객 개인정보가 1,000명분 이상 있어요")["reply"]
        self.assertIn("[신고 기한] 개인정보", r)

    def test_nothing_changed(self):
        a = Agent(client=make_client())
        a.handle(FIRST)
        r = a.handle("네 알겠습니다")["reply"]
        self.assertIn("[변화 없음]", r)

    def test_state_survives_token(self):
        a = Agent(client=make_client())
        a.handle(FIRST)
        b = Agent.from_token(a.snapshot_token(), client=make_client())
        self.assertNotIn("[심각도]", b.handle("백업은 없어요")["reply"])

    def test_severity_change_shows_arrow(self):
        a = Agent(client=make_client())
        a.handle("거래처에서 계좌 변경 메일 받았냐고 전화가 왔어요")
        before = a.sev.level
        r = a.handle("거래처가 이미 송금했대요")["reply"]
        if a.sev.level != before:
            self.assertIn(f"[심각도] {severity_label(before)} → {a.sev.name}", r)
            self.assertNotIn(before, r)  # 화면에는 P1~P4 코드 대신 쉬운 말


class RecordingClaude(ClaudeClient):
    def __post_init__(self):
        super().__post_init__()
        self.systems = []

    def chat(self, messages, **kw):
        self.systems.append(messages[0]["content"])
        return "브리핑 문장"


class TestFollowupBrief(unittest.TestCase):
    def test_followup_prompt_after_first_brief(self):
        c = RecordingClaude(api_key="k", offline=False)
        a = Agent(client=c)
        a.handle(FIRST, defer=True)
        a._narrate(FIRST)
        a.handle("백업은 없어요", defer=True)
        a._narrate("백업은 없어요")
        self.assertEqual(c.systems[0], agent_mod.NARRATE_PROMPT)
        self.assertEqual(c.systems[1], agent_mod.NARRATE_FOLLOWUP_PROMPT)
        self.assertIn("브리핑 문장", a.shown["brief"])


if __name__ == "__main__":
    unittest.main()
