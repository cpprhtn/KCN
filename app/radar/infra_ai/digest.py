"""The model's input: NVD records for the selected topics, tagged, ranked, capped, with EPSS added."""
import collections

from .. import config, epss
from .common import clip
from .nvd import item as nvd_item
from .topics import ORDER, TOPICS, kernel_subsystem, topics_of

VEC_KEEP = ("AV", "AC", "PR", "UI", "S")


def short_vector(v):
    parts = dict(p.split(":", 1) for p in (v or "").split("/") if ":" in p)
    return "/".join(k + ":" + parts[k] for k in VEC_KEEP if k in parts)


def collect_items(fetched, selected):
    """Merge every query's records by CVE id; keep those with a selected topic."""
    by_id = {}
    for q, cves in fetched.items():
        for cve in cves:
            it = nvd_item(cve)
            if not it["id"] or it["status"] == "Rejected" or it["desc"].startswith("** REJECT"):
                continue
            t = topics_of(q, it["desc"])
            cur = by_id.get(it["id"])
            if cur:
                cur["topics"] |= t
            else:
                sub, body = kernel_subsystem(it["desc"])
                it.update(topics=t, sub=sub, body=body)
                by_id[it["id"]] = it
    sel = set(selected)
    return [it for it in by_id.values() if it["topics"] & sel]


def rank(it):
    rce = "AV:N" in it["vector"] and "PR:N" in it["vector"]
    return (it["kev"], (it.get("epss") or 0) >= 0.05, rce, it["score"] or 0, len(it["topics"] - {"kernel"}), it["published"])


def build(fetched, selected, days, start, end):
    """(prompt, allowed ids, stats, items shown on the page)."""
    items = collect_items(fetched, selected)
    e = epss.fetch([i["id"] for i in items], limit=config.INFRA_AI_MAX_ITEMS * 3) if items else {}
    for it in items:
        if it["id"] in e:
            it["epss"] = round(e[it["id"]][0], 5)
    items.sort(key=rank, reverse=True)
    keep = items[:config.INFRA_AI_MAX_ITEMS]

    stats = {"total": len(items), "sent": len(keep), "days": days, "from": start.isoformat(), "to": end.isoformat(),
             "byTopic": {k: sum(1 for i in items if k in i["topics"]) for k in ORDER if k in selected},
             "kev": sum(1 for i in items if i["kev"]), "unscored": sum(1 for i in items if i["score"] is None),
             "high": sum(1 for i in items if (i["score"] or 0) >= 7),
             "remoteNoAuth": sum(1 for i in items if "AV:N" in i["vector"] and "PR:N" in i["vector"])}
    subs = collections.Counter(i["sub"].split(": ")[0] for i in items if i["sub"])
    stats["kernelSubsystems"] = [{"label": k, "count": n} for k, n in subs.most_common(12)]

    if not keep:
        return "", set(), stats, []
    L = [f"# 기간: {start} ~ {end} ({days}일), 분석 주제: " + ", ".join(TOPICS[k]["label"] for k in ORDER if k in selected),
         f"# 전체 {stats['total']}건 중 위험 신호 순 상위 {stats['sent']}건을 보냅니다. CVSS 없음 {stats['unscored']}건(커널 CNA는 점수를 붙이지 않음).",
         "# 주제별 건수: " + ", ".join(f"{TOPICS[k]['label']} {n}" for k, n in stats["byTopic"].items()),
         "# 커널 서브시스템 상위: " + ", ".join(f"{s['label']} {s['count']}" for s in stats["kernelSubsystems"]), ""]
    for k in ORDER:
        if k not in selected:
            continue
        rows = [i for i in keep if k in i["topics"]]
        if not rows:
            continue
        L.append(f"## {TOPICS[k]['label']} ({len(rows)}건)")
        for i in rows:
            bits = [i["id"], i["published"],
                    ("CVSS " + format(i["score"], ".1f") + " " + short_vector(i["vector"])) if i["score"] is not None else "CVSS 없음",
                    i["cwe"] or "CWE 없음"]
            if i["sub"]:
                bits.append("커널 서브시스템 " + i["sub"])
            if i["kev"]:
                bits.append("CISA KEV 실제 악용(" + i["kevAdded"] + ")" + (" 조치: " + i["kevAction"] if i["kevAction"] else ""))
            if i.get("epss") is not None:
                bits.append(f"EPSS {i['epss'] * 100:.1f}%")
            if i["ranges"]:
                bits.append("영향 버전 " + ", ".join(i["ranges"]))
            other = sorted(i["topics"] - {k})
            if other:
                bits.append("관련 주제 " + ",".join(other))
            L.append("- " + " | ".join(bits) + " | " + clip(i["body"], 260))
        L.append("")
    shown = [{"id": i["id"], "published": i["published"], "score": i["score"], "vector": short_vector(i["vector"]),
              "cwe": i["cwe"], "sub": i["sub"], "kev": i["kev"], "epss": i.get("epss"), "topics": sorted(i["topics"]),
              "ranges": i["ranges"], "desc": clip(i["body"], 240)} for i in keep]
    return "\n".join(L), {i["id"] for i in keep}, stats, shown
