// Match parsed dependencies against KCN's package data (GHSA High/Critical + OpenSSF malicious packages).
import { pkgKey } from "./deps.js";
import { cmpVersion, fixFor, isAffected, rangeOverlaps } from "./version.js";

// Index the snapshot once: key -> {adv:[{it, p}], mal:[it]}
export function indexPackages(pkg) {
  const idx = new Map();
  const at = (k) => { if (!idx.has(k)) idx.set(k, { adv: [], mal: [] }); return idx.get(k); };
  (pkg.ghsa || []).forEach((it) => (it.p || []).forEach((p) => at(pkgKey(p.e, p.n)).adv.push({ it, p })));
  (pkg.mal || []).forEach((it) => at(pkgKey(it.e, it.n)).mal.push(it));
  return idx;
}

// -> {mal:[], vuln:[], check:[], clean:n, covered:n}
//   covered: deps whose package appears in KCN's data at all (the rest were not checked against anything)
//   mal: malicious package with this name (version listed as affected, or every version)
//   vuln: advisory whose range covers the installed version
//   check: advisory for this package but the version is unknown or only a range was given
export function scanDeps(deps, pkg) {
  const idx = indexPackages(pkg);
  const out = { mal: [], vuln: [], check: [], clean: 0, covered: 0 };
  deps.forEach((d) => {
    const hit = idx.get(pkgKey(d.e, d.n));
    if (!hit) { out.clean++; return; }
    out.covered++;
    let any = false;
    hit.mal.forEach((m) => {
      const vs = m.v || [];
      if (!vs.length || !d.v || vs.some((x) => cmpVersion(x, d.v) === 0)) { out.mal.push({ dep: d, it: m, exactHit: !!(d.v && vs.length) }); any = true; }
    });
    hit.adv.forEach(({ it, p }) => {
      // a range like ^1.0.0 may resolve to any version inside it, so check the whole range, not just 1.0.0
      const a = d.exact ? isAffected(d.v, p.r, p.fix) : d.spec ? rangeOverlaps(d.spec, p.r, p.fix) : isAffected(d.v, p.r, p.fix);
      if (a === false) return;
      any = true;
      const row = { dep: d, it, p, fix: fixFor(d.v, p.fix) };
      if (a === true && d.exact) out.vuln.push(row); else out.check.push(row);
    });
    if (!any) out.clean++;
  });
  const sev = (r) => (r.it.kev ? 2 : 0) + (r.it.sev === "C" ? 1 : 0);
  out.vuln.sort((a, b) => sev(b) - sev(a));
  out.check.sort((a, b) => sev(b) - sev(a));
  return out;
}
