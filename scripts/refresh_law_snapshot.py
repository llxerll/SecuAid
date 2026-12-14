"""법령 재확인 저장본(data/law_snapshot.json) 갱신 — Claude 웹 검색으로 지금 다시 확인해 덮어쓴다.

서버는 이 저장본을 LAW_CACHE_HOURS(기본 720시간 = 30일) 동안 첫 호출에 바로 쓴다. 기간이 지나면 저장본을 쓰지 않고
실시간으로 확인하므로(첫 호출 30초 안팎) 한 달에 한 번쯤 이 스크립트로 갱신해 커밋하면 된다.

    ANTHROPIC_API_KEY=... python scripts/refresh_law_snapshot.py
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["LAW_SNAPSHOT"] = "0"          # 저장본이 아니라 실제 검색 결과를 받는다

from jsecuguide import agent as agent_mod  # noqa: E402
from jsecuguide.agent import Agent  # noqa: E402
from jsecuguide.ai import load_env, make_client  # noqa: E402


def main() -> int:
    load_env()
    client = make_client("claude")
    if not client.available:
        print("ANTHROPIC_API_KEY 가 없어 갱신할 수 없습니다.", file=sys.stderr)
        return 1
    check = Agent(client=client)._fetch_law_check()
    if check.get("status") != "live" or not check.get("answer"):
        print(f"재확인 실패: {check.get('error', check.get('status'))}", file=sys.stderr)
        return 1
    old = json.loads(agent_mod.LAW_SNAPSHOT.read_text(encoding="utf-8")) if agent_mod.LAW_SNAPSHOT.exists() else {}
    snap = {"_note": old.get("_note", ""), "provider": client.provider, "model": client.model}
    snap.update({k: v for k, v in check.items() if k not in ("drift", "cached", "snapshot")})
    agent_mod.LAW_SNAPSHOT.write_text(json.dumps(snap, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"갱신 완료: {snap['checked_at']} · 기한 {check.get('hours')} · 차이 {check.get('drift') or '없음'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
