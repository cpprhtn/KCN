// "내 스택": products and packages this visitor cares about, kept in this browser only.
import { pkgKey } from "./deps.js";
import { daysAgo, esc } from "./util.js";

export const EMPTY_STACK = { terms: [], pkgs: [] };

export const PRESETS = {
  sec: [
    ["경계 장비", ["Fortinet", "Ivanti", "Palo Alto", "SonicWall", "Citrix", "Cisco", "Juniper", "Check Point"]],
    ["서버·OS", ["Windows", "Microsoft Exchange", "Linux kernel", "VMware", "OpenSSH"]],
    ["국내 SW·NAS", ["한컴", "Hancom", "AhnLab", "Synology", "QNAP", "ipTIME"]],
  ],
  dev: [
    ["웹 프레임워크", ["Next.js", "React", "Node.js", "Express", "Vite"]],
    ["Python·AI", ["Python", "FastAPI", "Django", "Flask", "LangChain", "Ollama"]],
    ["인프라·BaaS", ["Docker", "nginx", "Supabase", "Redis", "PostgreSQL"]],
  ],
};

const termRe = (t) => new RegExp("(^|[^\\p{L}\\p{N}])" + esc(t) + "($|[^\\p{L}\\p{N}])", "iu");

// Text each kind of item is matched on. Summaries are left out on purpose: short terms hit too much prose.
function haystack(it, kind) {
  switch (kind) {
    case "kev": case "critical": case "cve":
      return [it.vendor, it.product, it.name, ...(it.products || [])].filter(Boolean).join(" | ");
    case "upd": return [it.vendor, ...(it.products || [])].join(" | ");
    case "ghsa": return (it.p || []).map((p) => p.n).join(" | ");
    case "mal": return it.n || "";
    case "kisa": return [it.vendor, it.title].filter(Boolean).join(" | ");
    case "rss": case "intel": return it.title || "";
    default: return "";
  }
}

function pkgKeys(it, kind) {
  if (kind === "ghsa") return (it.p || []).map((p) => pkgKey(p.e, p.n));
  if (kind === "mal") return [pkgKey(it.e, it.n)];
  return [];
}

// Compile once per stack change; returns (item, kind) -> matched term or "" (falsy).
export function stackMatcher(stack) {
  const terms = (stack.terms || []).filter(Boolean).map((t) => [t, termRe(t)]);
  const pkgs = new Set((stack.pkgs || []).map((p) => pkgKey(p.e, p.n)));
  if (!terms.length && !pkgs.size) return () => "";
  return (it, kind) => {
    for (const k of pkgKeys(it, kind)) if (pkgs.has(k)) return k.split(":").slice(1).join(":");
    const h = haystack(it, kind);
    if (!h) return "";
    for (const [t, re] of terms) if (re.test(h)) return t;
    return "";
  };
}

export const stackSize = (s) => (s.terms || []).length + (s.pkgs || []).length;

export const HIT_KIND = { kev: "실제 악용", critical: "고위험 신규", upd: "제품 업데이트", ghsa: "패키지 취약점", mal: "악성 패키지", kisa: "KISA", rss: "KNVD", intel: "해외 소식" };

// One-line title of a stack hit, for the 오늘 card and the copied report.
export function hitLabel(h) {
  const it = h.it;
  if (h.kind === "kev" || h.kind === "critical") return it.id + " " + [it.vendor, it.product].filter((x) => x && x !== "n/a").join(" · ");
  if (h.kind === "upd") return it.vendor + " 보안 업데이트 " + (it.products || []).slice(0, 3).join(", ") + " (CVE " + (it.count || it.cves.length) + "건)";
  if (h.kind === "ghsa") return (it.p || []).map((p) => p.n).join(", ") + " · " + it.id;
  if (h.kind === "mal") return it.n + " (" + it.e + ")";
  return it.title;
}

// Recent items that hit the stack, most urgent first: [{kind, view, it, m, date, key}]
export function stackHits(data, mine, done = {}, since = { kev: 30, critical: 14, upd: 30, ghsa: 30, mal: 14, kisa: 30, rss: 30, intel: 14 }) {
  const out = [];
  const add = (kind, view, arr, dateOf, keyOf, rank) => arr.forEach((it) => {
    const d = dateOf(it);
    if (d < daysAgo(since[kind])) return;
    const m = mine(it, kind);
    if (m && !done[keyOf(it)]) out.push({ kind, view, it, m, date: d, key: keyOf(it), rank: rank(it) });
  });
  add("kev", "kev", data.kev, (x) => x.added, (x) => x.id, () => 9);
  add("mal", "mal", data.pkg.mal || [], (x) => x.pub, (x) => "pkg:" + x.id, () => 9);
  add("critical", "critical", data.critical, (x) => x.published, (x) => x.id, (x) => (x.kev || x.exploitation === "active" ? 8 : 5));
  add("ghsa", "pkg", data.pkg.ghsa || [], (x) => x.pub, (x) => "pkg:" + x.id, (x) => (x.kev ? 8 : x.sev === "C" ? 5 : 3));
  add("upd", "upd", data.updates, (x) => x.date, (x) => x.gid, (x) => (x.kev.length ? 8 : x.maxScore >= 9 ? 4 : 2));
  add("kisa", "domestic", data.kisa, (x) => x.date, (x) => "kisa:" + x.ntt, () => 3);
  const grp = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f.group || "knvd"]));
  add("rss", "domestic", data.rss.items.filter((x) => grp[x.feed] !== "intel"), (x) => x.date, (x) => "rss:" + x.feed + ":" + x.id, () => 1);
  add("intel", "intel", data.rss.items.filter((x) => grp[x.feed] === "intel"), (x) => x.date, (x) => "rss:" + x.feed + ":" + x.id, () => 1);
  return out.sort((a, b) => b.rank - a.rank || (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
}

export function addTerms(stack, list) {
  const have = new Set(stack.terms.map((t) => t.toLowerCase()));
  const add = list.map((t) => t.trim()).filter((t) => t && !have.has(t.toLowerCase()) && have.add(t.toLowerCase()));
  return add.length ? { ...stack, terms: [...stack.terms, ...add] } : stack;
}

export function addPkgs(stack, deps) {
  const have = new Set(stack.pkgs.map((p) => pkgKey(p.e, p.n)));
  const add = deps.filter((d) => !have.has(pkgKey(d.e, d.n)) && have.add(pkgKey(d.e, d.n))).map((d) => ({ e: d.e, n: d.n, v: d.v || null }));
  return add.length ? { ...stack, pkgs: [...stack.pkgs, ...add] } : stack;
}
