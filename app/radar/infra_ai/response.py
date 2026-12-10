"""Parsing the model's JSON. CVE ids that were not in the input are dropped, from lists and prose."""
import json
import re

from .common import CVE_RE, clip

THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
RISKS = ("high", "medium", "low")
PRIS = ("P0", "P1", "P2", "P3")
TOPIC_KEYS = ("ceph", "kernel", "virt", "network")


def _scrub(text, allowed):
    for i in set(CVE_RE.findall(text)):
        if i not in allowed:
            text = text.replace(i, "").replace("()", "")
    return " ".join(text.split())


def parse(text, allowed, selected):
    t = THINK_RE.sub("", text or "").strip()
    a, b = t.find("{"), t.rfind("}")
    if a < 0 or b <= a:
        raise ValueError("JSON을 찾지 못함: " + t[:200])
    obj = json.loads(t[a:b + 1])
    s = lambda v, n: _scrub(clip(v, n), allowed)

    topics = []
    for tp in obj.get("topics") or []:
        if not isinstance(tp, dict) or tp.get("key") not in TOPIC_KEYS or tp.get("key") not in selected:
            continue
        items = []
        for it in tp.get("items") or []:
            if not isinstance(it, dict) or it.get("id") not in allowed:
                continue
            items.append({"id": it["id"], "title": s(it.get("title"), 60), "impact": s(it.get("impact"), 320),
                          "action": s(it.get("action"), 200), "priority": it.get("priority") if it.get("priority") in PRIS else "P3"})
        topics.append({"key": tp["key"], "risk": tp.get("risk") if tp.get("risk") in RISKS else "medium",
                       "summary": s(tp.get("summary"), 420), "items": items[:6]})
    order = {k: i for i, k in enumerate(TOPIC_KEYS)}
    topics.sort(key=lambda x: order[x["key"]])

    actions = []
    for x in obj.get("actions") or []:
        if isinstance(x, str):
            x = {"text": x}
        if not isinstance(x, dict) or not str(x.get("text") or "").strip():
            continue
        actions.append({"priority": x.get("priority") if x.get("priority") in PRIS else "P2", "text": s(x.get("text"), 220),
                        "ids": [i for i in (x.get("ids") or []) if isinstance(i, str) and i in allowed][:6]})
    actions.sort(key=lambda x: x["priority"])
    checks = [s(x, 200) for x in (obj.get("checks") or []) if isinstance(x, str) and x.strip()][:8]

    head = s(obj.get("headline"), 90)
    if not head or not (topics or actions):
        raise ValueError("headline/topics 비어 있음")
    return {"headline": head, "overview": s(obj.get("overview"), 700), "topics": topics, "actions": actions[:6],
            "checks": checks, "kernelPlan": s(obj.get("kernel_plan"), 500)}
