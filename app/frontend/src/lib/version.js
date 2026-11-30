// Version comparison for the dependency checker. Covers npm semver and the common PEP 440 shapes;
// it does not try to be a full resolver. Pure functions, no React.

// "1.2.3-beta.1" -> {nums:[1,2,3], pre:["beta",1]}; "1.0.0rc1" (PEP 440) -> pre ["rc",1]
function parse(v) {
  let s = String(v || "").trim().replace(/^v(?=\d)/i, "").replace(/\+.*$/, "");
  const m = s.match(/^(\d+(?:\.\d+)*)(.*)$/);
  if (!m) return null;
  const nums = m[1].split(".").map(Number);
  let rest = m[2].replace(/^[-._]/, "");
  // PEP 440 post/dev releases: 1.0.post1 sorts after 1.0, 1.0.dev1 before it
  if (/^post\d*/i.test(rest)) { nums.push(0, Number(rest.replace(/\D/g, "") || 0)); rest = ""; }
  const pre = rest ? rest.split(/[.-]|(?<=\D)(?=\d)|(?<=\d)(?=\D)/).filter(Boolean).map((x) => (/^\d+$/.test(x) ? Number(x) : x.toLowerCase())) : [];
  return { nums, pre };
}

export function cmpVersion(a, b) {
  const x = parse(a), y = parse(b);
  if (!x || !y) return String(a).localeCompare(String(b));
  const n = Math.max(x.nums.length, y.nums.length);
  for (let i = 0; i < n; i++) {
    const d = (x.nums[i] || 0) - (y.nums[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  // a release sorts after its own pre-releases
  if (!x.pre.length || !y.pre.length) return x.pre.length === y.pre.length ? 0 : x.pre.length ? -1 : 1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const p = x.pre[i], q = y.pre[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    if (p === q) continue;
    if (typeof p === "number" && typeof q === "number") return p < q ? -1 : 1;
    if (typeof p === "number") return -1;
    if (typeof q === "number") return 1;
    return p < q ? -1 : 1;
  }
  return 0;
}

const major = (v) => (parse(v) || { nums: [NaN] }).nums[0];

// Version written in a manifest ("^1.2.3", ">=2.0,<3", "~=1.4") -> {v, exact}
export function baseVersion(spec) {
  const s = String(spec || "").trim();
  if (!s || s === "*" || s === "latest") return null;
  const exact = /^(==|=)?\s*v?\d[\w.+-]*$/.test(s) && !/[*xX]$/.test(s);
  const m = s.match(/(\d+(?:\.\d+)*(?:[-.]?[A-Za-z]+\d*)?)/);
  return m ? { v: m[1], exact } : null;
}

const bump = (v, i) => { const n = (parse(v) || { nums: [0] }).nums.slice(0, i + 1); while (n.length <= i) n.push(0); n[i]++; return n.join("."); };

// Versions a manifest spec allows, as [lo, hi) with hi = null for "no upper bound".
//   ^1.2.3 -> [1.2.3, 2)   ^0.4.1 -> [0.4.1, 0.5)   ~1.2.3 -> [1.2.3, 1.3)   ~=1.4.2 -> [1.4.2, 1.5)
//   >=2.0,<3 -> [2.0, 3)   >=2.31 -> [2.31, null)   1.2.3 / ==1.2.3 -> exactly that version
export function specRange(spec) {
  const s = String(spec || "").trim();
  if (!s || s === "*" || s === "latest") return { lo: "0", hi: null };
  const parts = s.split(/\s*,\s*|\s+(?=[<>=~^!])/).filter(Boolean);
  let lo = null, hi = null;
  for (const p of parts) {
    const m = p.match(/^(\^|~=|~|>=|>|<=|<|===|==|=|!=)?\s*v?(\d[\w.+-]*)/);
    if (!m) continue;
    const [, op = "", v] = m;
    const n = (parse(v) || { nums: [0] }).nums;
    if (op === "^") { lo = v; hi = n[0] > 0 ? bump(v, 0) : n.length > 1 && n[1] > 0 ? bump(v, 1) : bump(v, 2); }
    else if (op === "~") { lo = v; hi = bump(v, Math.min(1, n.length - 1)); }
    else if (op === "~=") { lo = v; hi = bump(v, Math.max(0, n.length - 2)); }
    else if (op === ">=" || op === ">") lo = v;
    else if (op === "<" || op === "<=") hi = op === "<=" ? bump(v, n.length - 1) : v;
    else if (op === "!=") continue;
    else return { lo: v, hi: v, exact: true };
  }
  return lo || hi ? { lo: lo || "0", hi } : null;
}

// Could any version the spec allows fall inside an affected range?
export function rangeOverlaps(spec, ranges, fixes) {
  const r = specRange(spec);
  if (!r) return null;
  if (r.exact) return isAffected(r.lo, ranges, fixes);
  if (!ranges || !ranges.length) {
    // only fixed versions known: overlap when some fix lies above the lowest allowed version
    const fx = (fixes || []).filter(Boolean);
    return fx.length ? fx.some((f) => cmpVersion(f, r.lo) > 0) : null;
  }
  return ranges.some(([i, f, la]) => {
    const start = i && i !== "0" ? i : "0";
    if (r.hi != null && cmpVersion(start, r.hi) >= 0) return false;          // range starts above what the spec allows
    if (f) return cmpVersion(f, r.lo) > 0;                                  // fixed above the lowest allowed version
    if (la) return cmpVersion(la, r.lo) >= 0;
    return true;
  });
}

// ranges: [[introduced, fixed|null, lastAffected|null], ...] as kept by collect.ghsa_pkgs.
// Without ranges, fall back to the fixed versions: hit when below the fix of the same major line.
export function isAffected(ver, ranges, fixes) {
  if (!ver) return null;
  if (ranges && ranges.length) {
    return ranges.some(([i, f, la]) => {
      if (i && i !== "0" && cmpVersion(ver, i) < 0) return false;
      if (f) return cmpVersion(ver, f) < 0;
      if (la) return cmpVersion(ver, la) <= 0;
      return true;
    });
  }
  const fx = (fixes || []).filter(Boolean);
  if (!fx.length) return null;
  const same = fx.filter((f) => major(f) === major(ver));
  if (same.length) return same.some((f) => cmpVersion(ver, f) < 0);
  return fx.every((f) => cmpVersion(ver, f) > 0) ? false : cmpVersion(ver, fx.sort(cmpVersion)[0]) < 0;
}

// Smallest fixed version above the installed one (what to upgrade to).
export function fixFor(ver, fixes) {
  const fx = (fixes || []).filter(Boolean).sort(cmpVersion);
  if (!ver) return fx[0] || "";
  return fx.find((f) => major(f) === major(ver) && cmpVersion(f, ver) > 0) || fx.find((f) => cmpVersion(f, ver) > 0) || "";
}
