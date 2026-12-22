"""공개 사이트 보호 — AI 호출 한도, 응답 헤더, 요청 크기, 오류 노출, 세션 캐시 상한."""
from __future__ import annotations

import os
import unittest
from unittest import mock

import app as app_mod


class TestHardening(unittest.TestCase):
    def setUp(self):
        app_mod._AI_HITS.clear()
        self.addCleanup(app_mod._AI_HITS.clear)
        self.c = app_mod.app.test_client()

    def test_headers(self):
        res = self.c.get("/")
        self.assertEqual(res.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", res.headers["Content-Security-Policy"])
        self.assertEqual(self.c.get("/api/scenarios").headers["Cache-Control"], "no-store")

    def test_ai_limit_counts_only_ai_calls(self):
        ai = mock.Mock(available=True)
        with mock.patch.dict(os.environ, {"AI_RATE_LIMIT": "2"}), mock.patch.object(app_mod, "_client", return_value=ai):
            codes = [self.c.post("/api/none/enrich", json={}).status_code for _ in range(3)]
            self.assertEqual(codes, [404, 404, 429])
            blocked = self.c.post("/api/none/howto", json={})
            self.assertEqual(blocked.status_code, 429)
            self.assertIn("Retry-After", blocked.headers)
            self.assertEqual(self.c.post("/api/none/message", json={"defer": True}).status_code, 404)   # 판정은 막지 않는다
            other = self.c.post("/api/none/enrich", json={}, environ_base={"REMOTE_ADDR": "10.0.0.9"})
            self.assertEqual(other.status_code, 404)

    def test_no_limit_without_key(self):
        with mock.patch.dict(os.environ, {"AI_RATE_LIMIT": "1"}), \
                mock.patch.object(app_mod, "_client", return_value=mock.Mock(available=False)):
            self.assertEqual({self.c.post("/api/none/enrich", json={}).status_code for _ in range(3)}, {404})

    def test_bad_and_big_bodies(self):
        self.assertEqual(self.c.post("/api/none/message", json=["x"]).status_code, 404)
        with mock.patch.dict(app_mod.app.config, {"MAX_CONTENT_LENGTH": 100}):
            res = self.c.post("/api/none/message", json={"text": "가" * 500})
        self.assertEqual(res.status_code, 413)
        self.assertIn("너무 큽니다", res.get_json()["error"])

    def test_internal_error_hides_detail(self):
        with mock.patch.object(app_mod.Agent, "scenarios", side_effect=RuntimeError("/secret/path")), \
                self.assertLogs(app_mod.app.logger, "ERROR"):
            res = self.c.get("/api/scenarios")
        self.assertEqual(res.status_code, 500)
        self.assertNotIn("/secret/path", res.get_data(as_text=True))

    def test_session_cache_bounded(self):
        with mock.patch.object(app_mod, "MAX_SESSIONS", 3), mock.patch.object(app_mod, "SESSIONS", {}):
            for i in range(6):
                app_mod._remember(f"s{i}", mock.Mock())
            self.assertEqual(list(app_mod.SESSIONS), ["s3", "s4", "s5"])


if __name__ == "__main__":
    unittest.main()
