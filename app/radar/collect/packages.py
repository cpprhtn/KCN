"""Package advisories (GitHub reviewed, High/Critical) and malicious packages (OpenSSF), read from shallow git clones."""
import datetime as dt
import json
import os
import re
import shutil
import subprocess

from .. import pkgintel
from .common import clean, days_ago, log

PKG_DAYS, MAL_DAYS = 30, 14
GHSA_RE = re.compile(r"^GHSA(-[0-9a-z]{4}){3}$")
MAL_RE = re.compile(r"^MAL-\d{4}-\d{1,8}$")
GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0")


def git(args, cwd=None, timeout=600, inp=None):
    r = subprocess.run(["git", "-c", "core.quotepath=off", "-c", "core.hooksPath=/dev/null"] + args, cwd=cwd, env=GIT_ENV,
                       capture_output=True, text=True, timeout=timeout, input=inp)
    if r.returncode != 0:
        raise RuntimeError("git " + " ".join(args[:2]) + ": " + (r.stderr or "")[-200:])
    return r.stdout


def ghsa_pkgs(a):
    """Packages of one GHSA/OSV advisory: [{e, n, fix:[...], r:[[introduced, fixed, last_affected], ...]}].
    r keeps the affected ranges so the browser can tell whether a given installed version is hit."""
    pk, seen = [], set()
    for af in a.get("affected") or []:
        pp = af.get("package") or {}
        e, n = clean(pp.get("ecosystem"), 24), clean(pp.get("name"), 120)
        if not e or not n or (e, n) in seen:
            continue
        seen.add((e, n))
        fx, rr = [], []
        for rg in af.get("ranges") or []:
            if (rg.get("type") or "").upper() == "GIT":
                continue
            cur = None
            for ev in rg.get("events") or []:
                if "introduced" in ev:
                    cur = [clean(ev["introduced"], 40) or "0", None, None]
                    rr.append(cur)
                elif cur is not None and ev.get("fixed"):
                    cur[1] = clean(ev["fixed"], 40)
                    fx.append(cur[1])
                    cur = None
                elif cur is not None and ev.get("last_affected"):
                    cur[2] = clean(ev["last_affected"], 40)
                    cur = None
                elif ev.get("fixed"):
                    fx.append(clean(ev["fixed"], 40))
        pk.append({"e": e, "n": n, "fix": fx[:4], "r": rr[:4]})
    return pk


def mal_item(a):
    """One OpenSSF malicious-package record -> compact item, or None. v: affected versions ([] = every version)."""
    mid = a.get("id", "")
    if not MAL_RE.match(mid) or a.get("withdrawn"):
        return None
    af = (a.get("affected") or [{}])[0]
    pp = af.get("package") or {}
    e, n = clean(pp.get("ecosystem"), 24), clean(pp.get("name"), 120)
    if not e or not n:
        return None
    g = [x for x in (a.get("aliases") or []) if GHSA_RE.match(str(x))]
    vs = [clean(v, 40) for v in (af.get("versions") or [])][:20]
    summ = clean(a.get("summary"), 160)
    k, t = pkgintel.classify(e, n, (a.get("summary") or "") + " " + (a.get("details") or "")[:4000])
    it = {"id": mid, "e": e, "n": n, "pub": str(a.get("published", ""))[:10], "g": g[0] if g else "", "v": vs, "k": k}
    if t:
        it["t"] = t
    if summ and not re.match(r"^Malicious code in \S+ \(\w+\)$", summ):
        it["s"] = summ  # the generic "Malicious code in x (npm)" line says nothing new
    return it


def fetch_ghsa(work, today, kev_ids):
    d = os.path.join(work, "ghsa")
    shutil.rmtree(d, ignore_errors=True)
    git(["clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", "https://github.com/github/advisory-database.git", d])
    months = sorted({(today - dt.timedelta(days=i)).strftime("%Y/%m") for i in range(0, PKG_DAYS + 3)})
    git(["sparse-checkout", "set"] + ["advisories/github-reviewed/" + m for m in months], cwd=d)
    cut_s = days_ago(today, PKG_DAYS)
    out = []
    for m in months:
        base = os.path.join(d, "advisories", "github-reviewed", m)
        if not os.path.isdir(base):
            continue
        for root, _, names in os.walk(base):
            for fn in names:
                if not fn.endswith(".json"):
                    continue
                try:
                    with open(os.path.join(root, fn)) as fh:
                        a = json.load(fh)
                except Exception:
                    continue
                gid = a.get("id", "")
                if not GHSA_RE.match(gid) or a.get("withdrawn"):
                    continue
                sv = ((a.get("database_specific") or {}).get("severity") or "").upper()
                pub = str(a.get("published", ""))[:10]
                if sv not in ("CRITICAL", "HIGH") or pub < cut_s:
                    continue
                pk = ghsa_pkgs(a)
                if not pk:
                    continue
                cves = [x for x in (a.get("aliases") or []) if re.match(r"^CVE-\d{4}-\d{4,}$", str(x))]
                out.append({"id": gid, "cve": cves[0] if cves else "", "sev": "C" if sv == "CRITICAL" else "H", "pub": pub,
                            "s": clean(a.get("summary"), 160), "p": pk[:4], "np": len(pk), "kev": bool(cves and cves[0] in kev_ids)})
    out.sort(key=lambda x: (x["kev"], x["sev"] == "C", x["pub"], x["id"]), reverse=True)
    shutil.rmtree(d, ignore_errors=True)
    return out[:800]


def fetch_mal(work, today):
    d = os.path.join(work, "mal")
    shutil.rmtree(d, ignore_errors=True)
    since = days_ago(today, MAL_DAYS)
    git(["clone", "-q", "--filter=blob:none", "--no-checkout", "--shallow-since=" + since, "https://github.com/ossf/malicious-packages.git", d])
    roots = git(["rev-list", "--max-parents=0", "HEAD"], cwd=d).split()
    if not roots:
        return []
    names = git(["diff", "--name-only", "-z", "--diff-filter=A", roots[-1], "HEAD", "--", "osv/malicious"], cwd=d).split("\0")
    paths = [x for x in names if x and re.match(r"^osv/malicious/[^/]+/.+/MAL-\d{4}-\d+\.json$", x) and "\n" not in x]
    if not paths:
        return []
    git(["checkout", "HEAD", "--pathspec-from-file=-", "--pathspec-file-nul"], cwd=d, inp="\0".join(paths) + "\0")
    out = []
    for x in paths:
        try:
            with open(os.path.join(d, x)) as fh:
                a = json.load(fh)
        except Exception:
            continue
        it = mal_item(a)
        if not it or it["pub"] < since:
            continue
        out.append(it)
    out.sort(key=lambda x: (x["pub"], x["id"]), reverse=True)
    shutil.rmtree(d, ignore_errors=True)
    out = out[:2500]
    pkgintel.mark_families(out)
    return out


def collect(prior_pkg, skip, work, today, kev_ids):
    """Returns (advisories, malicious packages, {ghsa, mal: ok|failed|skipped}). A source that fails keeps its previous list."""
    ghsa, mal = prior_pkg.get("ghsa", []) or [], prior_pkg.get("mal", []) or []
    if skip:
        status = (prior_pkg.get("_status") or {"ghsa": "skipped", "mal": "skipped"})
    else:
        status = {}
        for nm, fn in (("ghsa", lambda: fetch_ghsa(work, today, kev_ids)), ("mal", lambda: fetch_mal(work, today))):
            try:
                res = fn()
                status[nm] = "ok"
                if nm == "ghsa":
                    ghsa = res
                else:
                    mal = res
                log.info("packages %s %d", nm, len(res))
            except Exception as e:
                status[nm] = "failed"
                log.warning("packages %s FAILED %s", nm, str(e)[:200])
    pkg_cut, mal_cut = days_ago(today, PKG_DAYS), days_ago(today, MAL_DAYS)
    ghsa = [x for x in ghsa if x.get("pub", "") >= pkg_cut]
    mal = [x for x in mal if x.get("pub", "") >= mal_cut]
    # GHSA kev flag can change between runs even when the advisory list did not refresh
    for x in ghsa:
        x["kev"] = bool(x.get("cve") and x["cve"] in kev_ids)
    return ghsa, mal, status
