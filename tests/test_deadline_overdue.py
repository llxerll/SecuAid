"""72시간 이후 — 기한 경과와 '신고 완료' 표시 (v0.24)."""
from __future__ import annotations

import os
import unittest
from datetime import timedelta

os.environ.setdefault("AI_OFFLINE", "1")

from jsecuguide import deadline as deadline_mod
from jsecuguide import docs as docs_mod
from jsecuguide.agent import Agent
from jsecuguide.timeutil import kst_label, now_utc


def _agent_hours_ago(hours: float) -> Agent:
    a = Agent()
    a.load_scenario("s4_ransomware", preload=True)
    a.case.set_aware_at(now_utc() - timedelta(hours=hours), source="테스트", level="확인")
    a._recompute()
    return a


def _kst_text(dt) -> str:
    return kst_label(dt)[:10] + " " + kst_label(dt)[14:19]


class TestOverdue(unittest.TestCase):
    def test_overdue_after_72h(self):
        a = _agent_hours_ago(80)
        ddl = a.board()["deadlines"]
        self.assertEqual(len(ddl["overdue"]), 3)
        self.assertTrue(all(d["overdue"] for d in ddl["items"] if d["status"] == "해당"))
        self.assertTrue(all(d["remaining"].endswith("지남") and not d["remaining"].startswith("경과")
                            for d in ddl["items"] if d["remaining"]))

    def test_overdue_action_after_top_priority(self):
        a = _agent_hours_ago(80)
        acts = a.board()["actions"]
        idx = next(i for i, x in enumerate(acts) if x["ref"] == "법정 기한 경과")
        self.assertTrue(all(x["priority"] <= 1 for x in acts[:idx]))
        self.assertEqual(acts[idx]["howto"], "H_LATE_REPORT")

    def test_not_overdue_within_24h(self):
        a = _agent_hours_ago(1)
        self.assertEqual(a.board()["deadlines"]["overdue"], [])
        self.assertFalse(any(x["ref"] == "법정 기한 경과" for x in a.board()["actions"]))


class TestFiled(unittest.TestCase):
    def test_on_time_and_late(self):
        a = _agent_hours_ago(80)
        aware = a.case.aware_at
        a.set_filed("R_INTRUSION_REPORT", True, when=_kst_text(aware + timedelta(hours=20)))
        a.set_filed("R_PI_LEAK_REPORT", True, when=_kst_text(aware + timedelta(hours=75)), reason="유출 규모 확인 지연")
        items = {d["rule_id"]: d for d in a.board()["deadlines"]["items"]}
        self.assertTrue(items["R_INTRUSION_REPORT"]["filed"]["on_time"])
        self.assertFalse(items["R_INTRUSION_REPORT"]["overdue"])
        late = items["R_PI_LEAK_REPORT"]["filed"]
        self.assertFalse(late["on_time"])
        self.assertEqual(late["late"], "3시간 늦음")
        self.assertIsNone(items["R_PI_LEAK_REPORT"]["remaining"])
        self.assertEqual(a.board()["deadlines"]["overdue"], [items["R_PI_NOTICE"]["title"]])

    def test_all_filed_clears_next_due(self):
        a = _agent_hours_ago(80)
        for rid in ("R_INTRUSION_REPORT", "R_PI_LEAK_REPORT", "R_PI_NOTICE"):
            a.set_filed(rid, True)
        ddl = a.board()["deadlines"]
        self.assertTrue(ddl["all_filed"])
        self.assertIsNone(ddl["next_due"])
        self.assertEqual(ddl["overdue"], [])
        self.assertFalse(any(x["ref"] == "법정 기한 경과" for x in a.board()["actions"]))

    def test_undo(self):
        a = _agent_hours_ago(80)
        a.set_filed("R_INTRUSION_REPORT", True)
        a.set_filed("R_INTRUSION_REPORT", False)
        self.assertNotIn("R_INTRUSION_REPORT", a.case.filed)
        self.assertEqual(len(a.board()["deadlines"]["overdue"]), 3)

    def test_future_or_unknown_rejected(self):
        a = _agent_hours_ago(5)
        with self.assertRaises(ValueError):
            a.set_filed("R_INTRUSION_REPORT", True, when="내일 오전 9시")
        with self.assertRaises(ValueError):
            a.set_filed("R_INTRUSION_REPORT", True, when="2099-01-01 09:00")
        self.assertIsNone(a.set_filed("NOPE", True))

    def test_snapshot_keeps_filed(self):
        a = _agent_hours_ago(80)
        a.set_filed("R_PI_NOTICE", True, reason="담당자 부재")
        b = Agent.from_snapshot(a.snapshot())
        self.assertEqual(b.case.filed["R_PI_NOTICE"]["reason"], "담당자 부재")


class TestDocs(unittest.TestCase):
    def test_report_has_delay_reason_slot(self):
        a = _agent_hours_ago(80)
        line = docs_mod._deadline_line(a.case, "R_INTRUSION_REPORT")
        self.assertIn("경과", line)
        self.assertIn("늦어진 사유", line)

    def test_report_after_late_filing(self):
        a = _agent_hours_ago(80)
        aware = a.case.aware_at
        a.set_filed("R_INTRUSION_REPORT", True, when=_kst_text(aware + timedelta(hours=30)), reason="담당자 부재")
        line = docs_mod._deadline_line(a.case, "R_INTRUSION_REPORT")
        self.assertIn("6시간 늦음", line)
        self.assertIn("담당자 부재", line)

    def test_timeline_and_docs_refresh(self):
        a = _agent_hours_ago(80)
        a.compose_docs(wait_law=False)
        a.set_filed("R_INTRUSION_REPORT", True, reason="확인 지연")
        self.assertIn("제출 완료", a.case.docs["tpl_timeline"]["body"])
        self.assertIn("제출", a.case.docs["tpl_intrusion_report"]["body"])


class TestDeadlineObject(unittest.TestCase):
    def test_late_minutes_zero_without_filing(self):
        a = _agent_hours_ago(80)
        d = deadline_mod.compute(a.case)[0]
        self.assertEqual(d.late_minutes(), 0)
        self.assertTrue(d.is_overdue())


if __name__ == "__main__":
    unittest.main()
