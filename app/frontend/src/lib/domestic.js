// KISA 보호나라 notices and KNVD RSS items merged into one "국내 공지" list. Pure, no React.

const normTitle = (t) => String(t || "").replace(/\s+/g, "").replace(/[[\]()·.,]/g, "").toLowerCase();
const dayDiff = (a, b) => Math.abs((Date.parse(a) - Date.parse(b)) / 864e5);

export const URGENT_RE = /긴급|랜섬웨어|악용|공격\s*주의|주의\s*권고|침해|해킹|제로데이/;
export const EXPLOIT_RE = /악용|랜섬웨어|침해|해킹|제로데이/;
const BODY_ITW_RE = /실제\s*공격에\s*(악용|사용)|악용\s*(사례|중|되고|확인)|공격\s*(사례|발생|이\s*확인)/;

// -> [{key, keys, srcs, title, date, link, links, body, cves, kind, vendor, cvss, sev, lang, feed, id, ntt, kisa}]
//    newest first. keys: every done-key this notice was saved under (KISA and KNVD keys stay valid).
export function domesticItems(data) {
  const feeds = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f]));
  const out = (data.kisa || []).map((k) => ({
    key: "kisa:" + k.ntt, keys: ["kisa:" + k.ntt], srcs: ["kisa"], title: k.title, date: k.date, link: k.url,
    links: [["보호나라 원문", k.url]], body: k.body || "", cves: k.cves || [], kind: k.kind, vendor: k.vendor || "", ntt: k.ntt, kisa: k,
  }));
  const byTitle = new Map(out.map((x) => [normTitle(x.title), x]));
  data.rss.items.forEach((r) => {
    const f = feeds[r.feed] || {};
    if ((f.group || "knvd") !== "knvd") return;
    const key = "rss:" + r.feed + ":" + r.id;
    const twin = byTitle.get(normTitle(r.title));
    if (twin && dayDiff(twin.date, r.date) <= 2) {
      // same notice on both sites: one row, both sources
      twin.keys.push(key); twin.srcs.push(r.feed); twin.links.push(["KNVD 원문", r.link]);
      if (!twin.body && r.body) twin.body = r.body;
      twin.cves = [...new Set([...twin.cves, ...r.cves])];
      if (r.cvss != null) { twin.cvss = r.cvss; twin.sev = r.sev; }
      return;
    }
    out.push({ key, keys: [key], srcs: [r.feed], title: r.title, date: r.date, link: r.link, links: [["KNVD 원문", r.link]],
      body: r.body || "", cves: r.cves, kind: r.feed === "knvd-vuln" ? "vuln" : "notice", vendor: "", cvss: r.cvss, sev: r.sev,
      lang: r.lang, feed: r.feed, id: r.id, rss: r });
  });
  return out.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
}

export const isDone = (n, done) => n.keys.some((k) => done[k]);

// Recent domestic notices that belong on "오늘": urgent wording or a CVE that is on the KEV list.
export function urgentDomestic(data, done, since, items) {
  const kevIds = new Set(data.kev.map((k) => k.id));
  return (items || domesticItems(data)).filter((n) => n.date >= since && !isDone(n, done))
    .map((n) => {
      const kevHit = n.cves.some((c) => kevIds.has(c));
      // bodies say "악용할 수 있는" for almost every bug, so only explicit in-the-wild wording counts there
      const bodyHit = BODY_ITW_RE.test((n.body || "").slice(0, 1200));
      const word = (n.title.match(URGENT_RE) || [])[0];
      if (!kevHit && !bodyHit && !word) return null;
      const why = kevHit ? "KEV(실제 악용)에 오른 CVE 포함: " + n.cves.filter((c) => kevIds.has(c)).slice(0, 2).join(", ")
        : bodyHit ? "본문에 실제 공격·악용 사례 언급" : "제목에 '" + word.trim() + "'";
      return { n, exploit: kevHit || bodyHit || EXPLOIT_RE.test(n.title), why };
    })
    .filter(Boolean);
}
