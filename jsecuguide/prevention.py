"""재발 방지 — 사고 처리·가이드 다음, 지란지교 패밀리 제품 중 이번 사고를 막을 수 있는 것을 고른다.

원칙
- 제품 정보와 추천 이유는 data/products.json(계열사 제품소개서 기준) 하나에서만 온다.
  AI가 제품 기능을 지어내지 않도록, 추천은 규칙(유형 → 제품, 사건 사실 → 제품)으로만 만든다.
- 순서: ① 이 유형을 막는 제품 → ② 이번 사건에서 드러난 사실(개인정보 유출·백업 미흡·숨김 규칙)로 더할 제품
  (목록 제한에 밀리지 않게 자리를 남겨 둔다) → ③ 나머지 유형 제품 → ④ 남는 자리에 평시 대비(훈련·컨설팅). 같은 제품은 한 번만, 사건 사실에서 나온 이유는 덧붙인다.
- 제품소개서가 바뀌면 data/products.json 만 고치면 된다(화면·문서·API가 모두 이 파일을 읽는다).
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from . import categories as category_mod

DATA = Path(__file__).resolve().parent.parent / "data" / "products.json"


@lru_cache(maxsize=1)
def catalog() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _product(pid: str) -> dict | None:
    cat = catalog()
    prod = next((p for p in cat["products"] if p["id"] == pid), None)
    if not prod:
        return None
    comp = next((c for c in cat["companies"] if c["id"] == prod["company"]), {})
    name = comp.get("name", "")
    maker = prod.get("maker", "")
    out = {k: v for k, v in prod.items() if k != "source"}     # source 는 정리용 메모 — 화면·문서에는 내보내지 않는다
    return {**out, "company_name": name, "company_url": comp.get("url", ""),
            "company_label": f"{maker} · {name} 판매" if maker else name,
            "link": prod.get("url") or comp.get("url", "")}


def _category_id(case, det) -> str | None:
    cid = case.value("category")
    if category_mod.get(cid):
        return cid
    itype = case.value("incident_type")
    if not itype:
        return None
    if itype == "ato":
        sigs = set(det.signal_ids()) if det is not None else set()
        bec = {"SIG_VENDOR_ACCOUNT_CHANGE", "SIG_CEO_TRANSFER", "SIG_PAYROLL_REQUEST"}
        return "CAT01_BEC_ACCOUNT_CHANGE" if sigs & bec else "CAT02_MAIL_ACCOUNT_ATO"
    return next((c.id for c in category_mod.CATEGORIES if c.incident_type == itype), None)


def _rule_matches(rule: dict, case, det) -> bool:
    when = rule.get("when", {})
    if "fact" in when:
        return case.value(when["fact"]) in when.get("in", [])
    if "signal" in when:
        sigs = set(det.signal_ids()) if det is not None else set()
        return bool(sigs & set(when["signal"]))
    return False


def recommend(case, det=None) -> dict:
    """사건에 맞는 재발 방지 제품 목록. 유형도 사건 사실도 없으면 빈 목록."""
    cat = catalog()
    meta = cat.get("meta", {})
    limit = int(meta.get("max_items", 5))
    cid = _category_id(case, det)
    items: list[dict] = []

    def add(pid: str, why: str, basis: str) -> None:
        for it in items:
            if it["id"] == pid:
                if basis == "이번 사건" and why not in it["why_case"]:
                    it["why_case"].append(why)
                return
        prod = _product(pid)
        if prod is None:
            return
        items.append({**prod, "why": why, "basis": basis, "why_case": []})

    cat_refs = cat.get("categories", {}).get(cid, []) if cid else []
    rule_refs = [ref for rule in cat.get("rules", []) if _rule_matches(rule, case, det) for ref in rule.get("add", [])]
    # 이번 사건에서 드러난 사실(개인정보 유출 등)로 더하는 제품은 목록 길이 제한에 밀려 빠지지 않게 자리를 남겨 둔다.
    # 유형 추천은 최소 3개는 앞에 보여 주고, 남은 유형 추천은 사건 추천 뒤에 이어서 채운다.
    reserve = min(len({r["product"] for r in rule_refs}), max(limit - 3, 0))
    head = max(limit - reserve, 0)
    for ref in cat_refs[:head]:
        add(ref["product"], ref["why"], "유형")
    for ref in rule_refs:
        add(ref["product"], ref["why"], "이번 사건")
    for ref in cat_refs[head:]:
        add(ref["product"], ref["why"], "유형")
    # 유형·사건에서 나온 추천을 먼저 채우고, 남는 자리에 평시 대비를 넣는다(유형도 사실도 없으면 비워 둔다).
    for ref in (cat.get("baseline", []) if items else []):
        if len(items) >= limit:
            break
        add(ref["product"], ref["why"], "평시 대비")
    items = items[:max(limit, 1)]

    c = category_mod.get(cid)
    return {
        "title": meta.get("title", "재발 방지"),
        "notice": meta.get("notice", ""),
        "version": meta.get("version", ""),
        "category": {"id": c.id, "name": c.name} if c else None,
        "items": items,
    }


def public_catalog() -> dict:
    """/api/products — 제품 목록 그대로(편집·확인용)."""
    cat = catalog()
    return {"meta": cat.get("meta", {}), "companies": cat.get("companies", []), "products": cat.get("products", [])}


def report_lines(rec: dict) -> list[str]:
    """문서(경영진 보고)에 넣을 재발 방지 문단."""
    if not rec or not rec.get("items"):
        return []
    lines = []
    for i, it in enumerate(rec["items"], 1):
        extra = " ".join(it.get("why_case") or [])
        lines.append(f"  {i}. {it['name']}({it['name_en']}, {it['company_label']}) — {it['area']}: {it['why']}"
                     + (f" {extra}" if extra else ""))
    lines.append(f"  ※ {rec.get('notice', '')}".rstrip())
    return lines
