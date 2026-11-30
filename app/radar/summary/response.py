"""Parsing the model's JSON. Only ids that were in the input survive, in the id lists and in the prose."""
import json
import re

from .common import CVE_RE, clip

THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.M)
LEVELS = ("urgent", "watch", "info")
PKG_ID_RE = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}|MAL-\d{4}-\d{1,8}")


def parse(text, allowed, sources=None):
    t = THINK_RE.sub("", text).strip()
    t = FENCE_RE.sub("", t).strip()
    a, b = t.find("{"), t.rfind("}")
    if a < 0 or b <= a:
        raise ValueError("JSON을 찾지 못함: " + t[:200])
    obj = json.loads(t[a:b + 1])
    head = clip(obj.get("headline"), 90)
    points = []
    for p in obj.get("points") or []:
        if not isinstance(p, dict):
            continue
        txt = clip(p.get("text"), 320)
        title = clip(p.get("title"), 60)
        if not (txt or title):
            continue
        ids = [i for i in (p.get("ids") or []) if isinstance(i, str) and i in allowed]
        # ids mentioned in the prose must also exist in the input
        bogus = [i for i in CVE_RE.findall(title + " " + txt) if i not in allowed]
        for i in bogus:
            txt = txt.replace(i, "").replace("()", "").strip()
            title = title.replace(i, "").strip()
        lvl = p.get("level") if p.get("level") in LEVELS else "info"
        src = []
        for x in p.get("sources") or []:
            x = str(x).strip().strip("[]").strip() if isinstance(x, str) else ""
            if x and x not in src and (sources is None or x in sources):
                src.append(x)
        points.append({"level": lvl, "title": title, "text": txt, "ids": ids[:4], "sources": src[:5]})
    actions = [clip(x, 160) for x in (obj.get("actions") or []) if isinstance(x, str) and x.strip()][:5]
    if not head or not points:
        raise ValueError("headline/points 비어 있음")
    order = {l: i for i, l in enumerate(LEVELS)}
    points.sort(key=lambda p: order[p["level"]])
    return {"headline": head, "points": points[:8], "actions": actions, "dev_points": parse_dev(obj.get("dev_points"), allowed)}


def parse_dev(raw, allowed):
    """Developer points: same id rule as points (only ids that were in the input), CVE/GHSA/MAL ids in prose dropped."""
    out = []
    for p in raw if isinstance(raw, list) else []:
        if not isinstance(p, dict):
            continue
        title, txt, fix = clip(p.get("title"), 60), clip(p.get("text"), 320), clip(p.get("fix"), 160)
        for i in set(CVE_RE.findall(title + " " + txt + " " + fix) + PKG_ID_RE.findall(title + " " + txt + " " + fix)):
            if i not in allowed:
                title, txt, fix = (x.replace(i, "").replace("()", "").strip() for x in (title, txt, fix))
        if not (title or txt):
            continue
        ids = [i for i in (p.get("ids") or []) if isinstance(i, str) and i in allowed][:4]
        pkgs = [clip(x, 80) for x in (p.get("pkgs") or []) if isinstance(x, str) and x.strip()][:4]
        out.append({"title": title, "text": txt, "ids": ids, "pkgs": pkgs, "fix": fix})
    return out[:5]
