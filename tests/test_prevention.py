"""재발 방지(지란지교 패밀리 제품) 추천 테스트 — 카탈로그 정합성·유형별 추천·사건 사실 반영·문서 반영."""
import os
import unittest

os.environ.setdefault("AI_OFFLINE", "1")

from jsecuguide import categories as cat_mod  # noqa: E402
from jsecuguide import prevention  # noqa: E402
from jsecuguide.agent import Agent  # noqa: E402
from jsecuguide.ai import make_client  # noqa: E402


def agent():
    return Agent(client=make_client())


class TestCatalog(unittest.TestCase):
    def test_references_exist(self):
        cat = prevention.catalog()
        pids = {p["id"] for p in cat["products"]}
        cids = {c["id"] for c in cat["companies"]}
        self.assertEqual(len(pids), len(cat["products"]), "제품 id 중복")
        for p in cat["products"]:
            self.assertIn(p["company"], cids, p["id"])
            for k in ("name", "name_en", "area", "summary"):
                self.assertTrue(p.get(k), f"{p['id']}.{k}")
        refs = [r for v in cat["categories"].values() for r in v] + cat["baseline"] \
            + [r for rule in cat["rules"] for r in rule["add"]]
        for r in refs:
            self.assertIn(r["product"], pids)
            self.assertTrue(r["why"])
        for c in cat["companies"]:
            self.assertTrue(c["url"] == "" or c["url"].startswith("https://"), c["id"])

    def test_every_category_has_a_recommendation(self):
        cat = prevention.catalog()
        for c in cat_mod.CATEGORIES:
            self.assertTrue(cat["categories"].get(c.id), c.id)
        self.assertEqual(set(cat["categories"]), {c.id for c in cat_mod.CATEGORIES})


class TestRecommend(unittest.TestCase):
    def test_no_category_no_items(self):
        a = agent()
        rec = a.board()["prevention"]
        self.assertEqual(rec["items"], [])
        self.assertIsNone(rec["category"])

    def test_category_order_and_limit(self):
        a = agent()
        a.apply_category("CAT08_INSIDER_LEAK", guide=False)
        rec = a.board()["prevention"]
        ids = [it["id"] for it in rec["items"]]
        self.assertEqual(ids[0], "officekeeper")
        self.assertIn("mailscreen", ids)
        self.assertLessEqual(len(ids), prevention.catalog()["meta"]["max_items"])
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(rec["category"]["id"], "CAT08_INSIDER_LEAK")
        self.assertTrue(all(it["company_name"] and it["company_label"] for it in rec["items"]))
        self.assertTrue(all("source" not in it for it in rec["items"]))   # 정리용 메모는 내보내지 않음

    def test_baseline_fills_remaining(self):
        a = agent()
        a.apply_category("CAT03_LOOKALIKE_SPOOF", guide=False)
        items = a.board()["prevention"]["items"]
        self.assertEqual([it["basis"] for it in items][:2], ["유형", "유형"])
        self.assertIn("zerodarkweb", [it["id"] for it in items])
        self.assertEqual(sum(1 for it in items if it["id"] == "mudfix"), 1)

    def test_distributed_product_label(self):
        a = agent()
        a.apply_category("CAT09_DDOS_OUTAGE", guide=False)
        it = a.board()["prevention"]["items"][0]
        self.assertEqual(it["id"], "f5waap")
        self.assertEqual(it["company_label"], "F5 · 지란지교에스앤씨 판매")

    def test_ssr_family_products(self):
        a = agent()
        a.apply_category("CAT07_WEB_DB_LEAK", guide=False)
        ids = [it["id"] for it in a.board()["prevention"]["items"]]
        for pid in ("metieye", "scanray", "coderay"):
            self.assertIn(pid, ids)
        b = agent()
        b.apply_category("CAT05_SERVER_ROOT", guide=False)
        items = {it["id"]: it for it in b.board()["prevention"]["items"]}
        self.assertIn("solidstep_cve", items)
        self.assertIn("solidstep", items)
        self.assertEqual(prevention.catalog()["meta"]["max_items"], len(items))
        cr = prevention._product("coderay")
        self.assertEqual(cr["company_label"], "트리니티소프트(에스에스알)")

    def test_privacy_family_six_products(self):
        """JSA 2주 개인정보·데이터 자료의 6개 제품이 모두 추천 경로에 있다."""
        cat = prevention.catalog()
        used = {r["product"] for refs in cat["categories"].values() for r in refs}
        used |= {r["product"] for rule in cat["rules"] for r in rule["add"]}
        for pid in ("pcfilter", "aifilter", "serverfilter", "webfilter", "wfscan", "axfilter"):
            self.assertIn(pid, used, pid)
        # 웹·DB 유출 + 개인정보 유출 확인: 웹 노출 방지·진단은 유형 추천으로, PC·서버·AI 필터는 사건 추천으로
        a = agent()
        a.apply_category("CAT07_WEB_DB_LEAK", guide=False)
        a.case.set_fact("personal_data_leak", "confirmed", "확인", "테스트")
        items = {it["id"]: it for it in a.board()["prevention"]["items"]}
        for pid in ("webfilter", "wfscan"):
            self.assertEqual(items[pid]["basis"], "유형")
        for pid in ("pcfilter", "serverfilter", "aifilter"):
            self.assertEqual(items[pid]["basis"], "이번 사건", pid)
        self.assertLessEqual(len(items), cat["meta"]["max_items"])

    def test_case_facts_add_reason(self):
        a = agent()
        a.run_scenario("s4_ransomware")
        a.case.set_fact("backup_status", "at_risk", "확인", "테스트")
        rec = a.board()["prevention"]
        self.assertEqual(rec["category"]["id"], "CAT04_RANSOMWARE")
        doc1 = next(it for it in rec["items"] if it["id"] == "docuone")
        self.assertTrue(doc1["why_case"], "백업 미흡이 추천 이유에 반영돼야 함")

    def test_ransomware_and_exec_report_include_prevention(self):
        a = agent()
        a.run_scenario("s4_ransomware")
        a.compose_docs()
        body = a.case.docs["tpl_ransom_report"]["body"]
        self.assertIn("재발 방지 — 지란지교 패밀리 제품", body)
        self.assertIn("스팸스나이퍼", body)

        b = agent()
        b.run_scenario("s1_bec_account_change")
        b.compose_docs()
        self.assertIn("재발 방지 — 지란지교 패밀리 제품", b.case.docs["tpl_exec_report"]["body"])


if __name__ == "__main__":
    unittest.main()
