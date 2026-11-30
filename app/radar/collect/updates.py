"""Product update groups: stored CVEs of widely used products, grouped by vendor x publish date."""
from .classify import is_exploited, is_remote_noauth


def build(crit_all, kev_ids):
    groups = {}
    for c in crit_all:
        if not c.get("major"):
            continue
        gid = (c["major"].replace(" ", "_") + ":" + c["published"])
        g = groups.setdefault(gid, {"gid": gid, "vendor": c["major"], "date": c["published"], "products": [], "cves": [],
                                    "maxScore": 0, "nCrit": 0, "nRemote": 0, "kev": [], "exploited": [], "active": [], "refs": []})
        g["cves"].append(c["id"])
        g["maxScore"] = max(g["maxScore"], c["score"])
        if c["score"] >= 9:
            g["nCrit"] += 1
        if is_remote_noauth(c):
            g["nRemote"] += 1
        if c["id"] in kev_ids:
            g["kev"].append(c["id"])
        if is_exploited(c):
            g["exploited"].append(c["id"])
        if c.get("exploitation") == "active":
            g["active"].append(c["id"])   # exploited holds PoC + active; the page colors these red, PoC-only orange
        for p in c.get("products") or [c.get("product")]:
            if p and p not in g["products"] and len(g["products"]) < 8:
                g["products"].append(p)
        for u in c.get("refs") or []:
            if u not in g["refs"] and len(g["refs"]) < 3:
                g["refs"].append(u)
    updates = sorted(groups.values(), key=lambda g: (g["date"], g["maxScore"]), reverse=True)
    by_id = {c["id"]: c for c in crit_all}
    for g in updates:
        its = sorted([by_id[i] for i in g["cves"] if i in by_id], key=lambda c: -c["score"])
        g["count"] = len(its)
        g["items"] = [{"id": c["id"], "score": c["score"], "product": c["product"], "av": c.get("av"), "pr": c.get("pr"), "ui": c.get("ui"),
                       "cwe": c.get("cwe", ""), "d": c["summary"][:160]} for c in its[:30]]
        g["fixes"] = _fixes(its)
        g["cves"] = [c["id"] for c in its]
    return updates


def _fixes(its):
    """Up to four "product version 이상" lines from the affected-version ranges."""
    fixes, seen = [], set()
    for c in its:
        for f in c.get("fix") or []:
            if not f.get("lt"):
                continue
            k = ((f.get("p") or c["product"] or "") + " " + f["lt"]).strip()
            if k not in seen and len(fixes) < 4:
                seen.add(k)
                fixes.append(k + " 이상")
    return fixes
