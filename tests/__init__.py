
# 법령 재확인 저장본(data/law_snapshot.json)은 기본으로 끈다 — 실시간 경로 테스트가 가짜 AI 호출을 셀 수 있도록.
# 저장본 자체는 tests/test_law_snapshot.py 에서 켜고 검증한다.
import os as _os
_os.environ.setdefault("LAW_SNAPSHOT", "0")
