// Unified search over everything the page has loaded. Pure functions, no React.
import { koOf } from "./util.js";

export const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;

const has = (q, ...parts) => parts.some((p) => p && String(p).toLowerCase().includes(q));
const rssGroup = (data) => {
  const g = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f.group || "knvd"]));
  return (it) => g[it.feed] || "knvd";
};
const byDate = (a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0);

// -> [{key, label, view, total, items:[{id, title, sub, date, cve?, href?, doneKey}]}], groups with hits only
export function searchAll(data, summary, query) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return [];
  const grpOf = rssGroup(data);
  const out = [];
  const push = (key, label, view, items) => { if (items.length) out.push({ key, label, view, total: items.length, items: items.sort(byDate) }); };

  push("kev", "실제 악용 (KEV)", "kev", data.kev.filter((k) => has(q, k.id, k.vendor, k.product, k.name, k.summary, koOf(data, k.id), (k.cwes || []).join(" ")))
    .map((k) => ({ id: k.id, cve: k.id, title: k.id + " " + [k.vendor, k.product].join(" · "), sub: koOf(data, k.id) || k.name, date: k.added })));

  push("critical", "고위험 CVE (9.0+)", "critical", data.critical.filter((c) => has(q, c.id, c.vendor, c.product, c.summary, c.cwe, koOf(data, c.id), (c.products || []).join(" ")))
    .map((c) => ({ id: c.id, cve: c.id, title: c.id + " " + [c.vendor, c.product].filter((x) => x && x !== "n/a").join(" · "), sub: koOf(data, c.id) || c.summary, date: c.published })));

  const upd = [];
  data.updates.forEach((g) => {
    const groupHit = has(q, g.vendor, (g.products || []).join(" "));
    (g.items || []).forEach((it) => {
      if (groupHit || has(q, it.id, it.product, it.d, koOf(data, it.id))) {
        upd.push({ id: it.id, cve: it.id, title: it.id + " " + g.vendor + " " + (it.product || ""), sub: koOf(data, it.id) || it.d, date: g.date, score: it.score });
      }
    });
    if (groupHit && !(g.items || []).length) upd.push({ id: g.gid, title: g.vendor + " 보안 업데이트", sub: (g.products || []).join(", "), date: g.date, view: "upd" });
  });
  push("upd", "제품 업데이트 (7.0+)", "upd", upd);

  const ghsa = (data.pkg.ghsa || []).filter((x) => has(q, x.id, x.cve, x.s, koOf(data, x.id), (x.p || []).map((p) => p.n).join(" ")))
    .map((x) => ({ id: x.id, cve: x.cve || "", href: "https://github.com/advisories/" + encodeURIComponent(x.id), title: (x.p || []).map((p) => p.n).join(", ") + " · " + x.id, sub: koOf(data, x.id) || x.s, date: x.pub }));
  const mal = (data.pkg.mal || []).filter((x) => has(q, x.n, x.id))
    .map((x) => ({ id: x.id, href: "https://osv.dev/vulnerability/" + encodeURIComponent(x.id), title: x.n + " (" + x.e + ") · 악성 패키지", sub: "", date: x.pub }));
  push("pkg", "패키지 취약점", "pkg", ghsa);
  push("mal", "악성 패키지", "mal", mal);

  const dom = (data.kisa || []).filter((k) => has(q, k.title, k.vendor, (k.cves || []).join(" "), k.body))
    .map((k) => ({ id: "kisa:" + k.ntt, href: k.url, title: k.title, sub: "KISA 보호나라", date: k.date, cves: k.cves || [] }));
  const rssHits = data.rss.items.filter((r) => has(q, r.title, r.body, r.cves.join(" "), koOf(data, "rss:" + r.feed + ":" + r.id + ":t")));
  rssHits.filter((r) => grpOf(r) === "knvd").forEach((r) => dom.push({ id: "rss:" + r.feed + ":" + r.id, href: r.link, title: r.title, sub: "KNVD", date: r.date, cves: r.cves }));
  push("domestic", "국내 공지", "domestic", dom);
  const kindOf = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f.kind || "news"]));
  const intelHit = (r) => ({ id: "rss:" + r.feed + ":" + r.id, href: r.link, title: koOf(data, "rss:" + r.feed + ":" + r.id + ":t") || r.title, sub: r.feed, date: r.date, cves: r.cves });
  push("intel", "해외 공식 권고", "intel", rssHits.filter((r) => grpOf(r) === "intel" && ["gov", "vendor"].includes(kindOf[r.feed])).map(intelHit));
  push("news", "연구·뉴스", "news", rssHits.filter((r) => grpOf(r) === "intel" && !["gov", "vendor"].includes(kindOf[r.feed]))
    .map((r) => ({ id: "rss:" + r.feed + ":" + r.id, href: r.link, title: koOf(data, "rss:" + r.feed + ":" + r.id + ":t") || r.title, sub: r.feed, date: r.date, cves: r.cves })));

  if (summary && summary.points) {
    const pts = summary.points.concat(summary.dev_points || []).filter((p) => has(q, p.title, p.text, (p.ids || []).join(" ")));
    push("ai", "최신 AI 요약", "ai", pts.map((p, i) => ({ id: "ai" + i, title: p.title, sub: p.text, date: summary.date || "" })));
  }
  return out;
}
