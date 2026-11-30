"""Aggregates for the insights page: KEV over the last year, new Critical CVEs over the last DAYS_CVE days."""
import collections
import datetime as dt
import statistics

from .classify import is_hot, sev_band
from .common import DAYS_CVE, days_ago

LAG_BANDS = [("le0", "공개 당일·이전", lambda x: x <= 0), ("d7", "1–7일", lambda x: 1 <= x <= 7), ("d30", "8–30일", lambda x: 8 <= x <= 30),
             ("d365", "31일–1년", lambda x: 31 <= x <= 365), ("old", "1년 초과", lambda x: x > 365)]
SEV_BANDS = [("critical", "Critical 9.0+"), ("high", "High 7.0–8.9"), ("medium", "Medium 4.0–6.9"), ("low", "Low"), ("none", "점수 없음")]


def months_back(today, n):
    y, m, out = today.year, today.month, []
    for _ in range(n):
        out.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return out[::-1]


def top(counter, n):
    return [{"label": a, "count": b} for a, b in counter.most_common() if a != "(미분류)"][:n]


def vtop(names, n):
    """Most frequent names, case-insensitive, labelled with the most used spelling."""
    g = collections.defaultdict(collections.Counter)
    for x in names:
        g[x.lower()][x] += 1
    rows = sorted(({"label": c.most_common(1)[0][0], "count": sum(c.values())} for c in g.values()), key=lambda r: -r["count"])
    return rows[:n]


def _kev_monthly(kev_all, today):
    mc = {m: [0, 0] for m in months_back(today, 24)}
    for k in kev_all:
        if k["added"][:7] in mc:
            mc[k["added"][:7]][0] += 1
            if k["ransomware"] == "Known":
                mc[k["added"][:7]][1] += 1
    return [{"month": m, "total": a, "ransomware": b} for m, (a, b) in mc.items()]


def _kev_lag_by_year(kev_all, today):
    out = []
    for y in range(today.year - 3, today.year + 1):
        ys = [k["lagDays"] for k in kev_all if k["added"].startswith(str(y)) and k["lagDays"] is not None]
        rec_ = [x for x in ys if x <= 365]
        out.append({"year": y, "n": len(ys), "medianRecent": statistics.median(rec_) if rec_ else None,
                    "within7": sum(1 for x in ys if x <= 7), "over1y": sum(1 for x in ys if x > 365)})
    return out


def _crit_funnel(crit):
    f_net = [c for c in crit if c["av"] == "N"]
    f_na = [c for c in f_net if c["pr"] == "N"]
    f_nu = [c for c in f_na if c["ui"] in ("N", None)]
    f_sig = [c for c in f_nu if is_hot(c)]
    return [{"key": "all", "label": "CVSS 9.0+ 신규", "count": len(crit)},
            {"key": "net", "label": "네트워크로 공격 가능 (AV:N)", "count": len(f_net)},
            {"key": "noauth", "label": "+ 인증 불필요 (PR:N)", "count": len(f_na)},
            {"key": "noui", "label": "+ 사용자 조작 불필요 (UI:N)", "count": len(f_nu)},
            {"key": "sig", "label": "+ PoC·악용 확인 또는 KEV", "count": len(f_sig)}]


def build(kev_all, crit, today):
    """kev_all: the whole KEV catalog; crit: CVSS 9.0+ published in the last DAYS_CVE days."""
    y_cut = days_ago(today, 365)
    k12 = [k for k in kev_all if k["added"] >= y_cut]
    lags = [k["lagDays"] for k in k12 if k["lagDays"] is not None]
    lag_dist = [{"key": k, "label": l, "count": sum(1 for x in lags if f(x))} for k, l, f in LAG_BANDS]
    sevc = collections.Counter(sev_band(k["score"]) for k in k12)
    kev_sev = [{"key": s, "label": l, "count": sevc.get(s, 0)} for s, l in SEV_BANDS]
    dlist = [(today - dt.timedelta(days=i)).isoformat() for i in range(DAYS_CVE - 1, -1, -1)]
    dc = collections.Counter(c["published"] for c in crit)
    return {
        "kevWindowFrom": y_cut, "kevWindowCount": len(k12), "kevLagKnown": len(lags),
        "kevLagMedian": statistics.median(lags) if lags else None, "kevLagDist": lag_dist, "kevLagByYear": _kev_lag_by_year(kev_all, today),
        "kevSeverity": kev_sev, "kevVendors": vtop([k["vendor"] for k in k12], 10),
        "kevCwe": top(collections.Counter(c for k in k12 for c in (k["cwes"][:1] or ["(미분류)"])), 8),
        "kevEdge": sum(1 for k in k12 if k["edge"]), "kevRansomware": sum(1 for k in k12 if k["ransomware"] == "Known"),
        "kevMonthly": _kev_monthly(kev_all, today),
        "critFunnel": _crit_funnel(crit),
        "critDaily": [{"date": d, "count": dc.get(d, 0)} for d in dlist],
        "critVendors": vtop([(c["vendor"] if c["vendor"].strip().lower() not in ("", "n/a", "unknown") else (c["assigner"] or "(미상)")).strip() for c in crit], 10),
        "critCwe": top(collections.Counter(c["cwe"] or "(미분류)" for c in crit), 8),
        "critSsvc": {"exploitation": dict(collections.Counter(c["exploitation"] or "unknown" for c in crit)),
                     "automatableYes": sum(1 for c in crit if c["automatable"] == "yes"),
                     "totalImpact": sum(1 for c in crit if c["techImpact"] == "total"),
                     "autoAndTotal": sum(1 for c in crit if c["automatable"] == "yes" and c["techImpact"] == "total"),
                     "rated": sum(1 for c in crit if c["exploitation"])},
        "kevCweUnclassified": sum(1 for k in k12 if not k["cwes"]),
        "critCweUnclassified": sum(1 for c in crit if not c["cwe"]),
        "critCvssVersion": dict(collections.Counter(c["cvssVersion"] for c in crit)),
        "critEdge": sum(1 for c in crit if c["edge"]),
    }
