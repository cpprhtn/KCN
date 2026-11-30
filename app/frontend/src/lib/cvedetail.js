// Everything the loaded data knows about one CVE, gathered for the CVE page. Pure, no React.
const EV = { crit_active: "실제 악용이 새로 확인됨", crit_poc: "공격 코드(PoC) 공개", kev_ransomware: "랜섬웨어 사용 확인" };

export function collectCve(data, summary, id) {
  const cid = String(id || "").toUpperCase();
  const kev = data.kev.find((k) => k.id === cid) || null;
  const crit = data.critical.find((c) => c.id === cid) || null;
  const upd = [];
  data.updates.forEach((g) => (g.items || []).forEach((it) => { if (it.id === cid) upd.push({ g, it }); }));
  if (!upd.length) data.updates.forEach((g) => { if ((g.cves || []).includes(cid)) upd.push({ g, it: null }); });
  const ghsa = (data.pkg.ghsa || []).filter((x) => x.cve === cid);
  const feeds = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f]));
  const rss = data.rss.items.filter((r) => r.cves.includes(cid));
  const knvd = rss.filter((r) => (feeds[r.feed] || {}).group !== "intel");
  const intel = rss.filter((r) => (feeds[r.feed] || {}).group === "intel");
  const kisa = (data.kisa || []).filter((k) => (k.cves || []).includes(cid));
  const pts = summary ? (summary.points || []).concat(summary.dev_points || []).filter((p) => (p.ids || []).includes(cid)) : [];
  const events = [];
  (data.changes || []).forEach((d) => (d.items || []).forEach((e) => { if (e.id === cid && EV[e.type]) events.push({ date: d.date, type: e.type, text: EV[e.type] }); }));

  // a single "best" record for the header: KEV > Critical > update item
  const base = kev || crit || (upd[0] && upd[0].it && { ...upd[0].it, vendor: upd[0].g.vendor }) || null;
  const pick = (k) => [kev, crit, upd[0] && upd[0].it].map((x) => x && x[k]).find((v) => v != null && v !== "");
  const info = base && {
    id: cid,
    vendor: pick("vendor") || (upd[0] ? upd[0].g.vendor : ""),
    product: pick("product") || "",
    score: pick("score"), vector: pick("vector"), cwe: pick("cwe") || (kev && kev.cwes && kev.cwes[0]) || "",
    summary: pick("summary") || pick("d") || "",
    published: pick("published") || (upd[0] ? upd[0].g.date : ""),
    epss: pick("epss"), epssP: pick("epssP"),
    av: pick("av"), pr: pick("pr"), ui: pick("ui"),
    exploitation: crit && crit.exploitation, automatable: crit && crit.automatable,
    fix: (crit && crit.fix && crit.fix.length ? crit.fix : kev && kev.fix) || [],
    refs: [...new Set([...(kev && kev.refs) || [], ...(crit && crit.refs) || [], ...upd.flatMap((u) => u.g.refs || [])])].slice(0, 6),
    edge: !!((kev && kev.edge) || (crit && crit.edge)),
  };

  // dated milestones, oldest first
  const tl = [];
  if (info && info.published) tl.push({ date: info.published, text: "CVE 공개", cls: "info" });
  events.forEach((e) => tl.push({ date: e.date, text: e.text, cls: e.type === "crit_poc" ? "poc" : "exploit" }));
  if (kev) {
    tl.push({ date: kev.added, text: "CISA KEV 등재 (실제 악용 확인)", cls: "exploit" });
    if (kev.due) tl.push({ date: kev.due, text: "미 연방기관 조치 기한", cls: "info" });
  }
  upd.forEach((u) => tl.push({ date: u.g.date, text: u.g.vendor + " 보안 업데이트 묶음에 포함", cls: "info" }));
  kisa.forEach((k) => tl.push({ date: k.date, text: "KISA 보호나라 공지", cls: "info" }));
  knvd.forEach((r) => tl.push({ date: r.date, text: "KNVD 공지", cls: "info" }));
  intel.forEach((r) => tl.push({ date: r.date, text: ((feeds[r.feed] || {}).label || r.feed) + " 보도·공지", cls: (feeds[r.feed] || {}).kind === "exploit" ? "poc" : "info" }));
  ghsa.forEach((x) => tl.push({ date: x.pub, text: "GitHub 보안 권고 " + x.id, cls: "info" }));
  tl.sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));

  const found = !!(info || ghsa.length || rss.length || kisa.length);
  return { id: cid, found, info, kev, crit, upd, ghsa, knvd, intel, kisa, points: pts, timeline: tl };
}
