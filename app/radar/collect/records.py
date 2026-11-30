"""Reading cvelistV5 CVE JSON records: CVSS, SSVC, CWE, reference links and affected versions."""
import re

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"

URL_OK = re.compile(r"^https?://[^\s\"'<>]{4,300}$")
SKIP_HOSTS = ("cisa.gov", "nvd.nist.gov", "cve.org", "cve.mitre.org")
HEXHASH = re.compile(r"^[0-9a-f]{12,}$", re.I)


def rec_url(cid):
    _, y, n = cid.split("-")
    return f"{RAW}{y}/{int(n)//1000}xxx/{cid}.json"


def best_cvss(rec):
    """(score, vector, source, version) of the highest CNA score, or of any ADP score when the CNA gave none."""
    out = []
    cont = rec.get("containers", {})
    blocks = [("CNA", cont.get("cna", {}))] + [("ADP:" + a.get("providerMetadata", {}).get("shortName", "?"), a) for a in cont.get("adp", []) or []]
    for src, b in blocks:
        for m in b.get("metrics", []) or []:
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if k in m and "baseScore" in m[k]:
                    try:
                        out.append((float(m[k]["baseScore"]), m[k].get("vectorString", ""), src, k.replace("cvssV", "").replace("_", ".")))
                    except (TypeError, ValueError):
                        pass
    if not out:
        return None
    cna = [o for o in out if o[2] == "CNA"]
    return max(cna or out, key=lambda o: o[0])


def vec_parts(v):
    return dict(p.split(":", 1) for p in (v or "").split("/") if ":" in p)


def ssvc(rec):
    r = {}
    for a in rec.get("containers", {}).get("adp", []) or []:
        for m in a.get("metrics", []) or []:
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o.get("content", {}).get("options", []):
                    for k, v in opt.items():
                        r[k.strip().lower()] = str(v).strip().lower()
    return r


def first_cwe(cna):
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []):
            if d.get("cweId"):
                return d["cweId"]
    return ""


def refs_from_record(cna):
    refs = cna.get("references", []) or []
    tagged = [r["url"] for r in refs if r.get("url") and set(r.get("tags") or []) & {"vendor-advisory", "patch", "mitigation", "release-notes"}]
    pool = tagged or [r.get("url") for r in refs[:2]]
    out = []
    for u in pool:
        if u and URL_OK.match(u) and not any(h in u for h in SKIP_HOSTS) and u not in out:
            out.append(u)
    return out[:3]


def refs_from_notes(notes):
    out = []
    for u in re.findall(r"https?://[^\s;]+", notes or ""):
        u = u.rstrip(".,)")
        if URL_OK.match(u) and not any(h in u for h in SKIP_HOSTS) and u not in out:
            out.append(u)
    return out[:3]


def ver_ok(s):
    """Keep human-readable versions only (no git hashes, no long comma lists)."""
    return len(s) <= 30 and "," not in s and not HEXHASH.match(s)


def fix_from_record(cna):
    """Affected-version summary: list of {p?, from?, lt|le} (max 8; lists show 3, the CVE page shows all)."""
    aff = [a for a in (cna.get("affected", []) or []) if a.get("versions")]
    multi = len({a.get("product") for a in aff}) > 1
    out = []
    for a in aff:
        for v in a.get("versions", []) or []:
            if v.get("status") != "affected":
                continue
            e = {}
            lt, le = str(v.get("lessThan") or ""), str(v.get("lessThanOrEqual") or "")
            if lt and lt not in ("*", "-") and ver_ok(lt):
                e["lt"] = lt
            elif le and le not in ("*", "-") and ver_ok(le):
                e["le"] = le
            else:
                continue
            fv = str(v.get("version") or "")
            if fv and fv not in ("0", "*", "-", "n/a") and ver_ok(fv):
                e["from"] = fv
            if multi:
                e["p"] = (a.get("product") or "")[:50]
            if e not in out:
                out.append(e)
            if len(out) >= 8:
                return out
    return out
