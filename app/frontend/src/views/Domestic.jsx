import { useMemo, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { domesticItems, isDone } from "../lib/domestic.js";
import { daysAgo, fmt, kisaRelated, mmdd } from "../lib/util.js";
import { Badge, CveLink, ExtLink, FilterSection, labelOf, PageHead, Seg } from "../components/common.jsx";
import { MineBadge, StackToggle } from "../components/Stack.jsx";
import { Term } from "../components/Term.jsx";
import { Body, leadOf } from "./Knvd.jsx";

const STEP = 30;
const RANGE = [[7, "7일"], [30, "30일"], [90, "90일"], [180, "180일"]];
const KIND = { update: "업데이트 권고", vuln: "취약점", notice: "주의·대응 권고" };

export default function Domestic() {
  const { data, ready, loadMsg, done, param, mine, stackOnly } = useApp();
  const feeds = useMemo(() => (data.rss.feeds || []).filter((f) => (f.group || "knvd") === "knvd"), [data.rss.feeds]);
  const SRC = [["all", "전체"], ["kisa", "보호나라 공지"], ["knvd", "KNVD 전체"], ...feeds.map((f) => [f.name, f.label || f.name])];
  // #kisa and #knvd (old links) land here with that source picked
  const [src, setSrc] = useState(param === "kisa" ? "kisa" : param === "knvd" ? "knvd" : "all");
  const [range, setRange] = useState(30);
  const [cveOnly, setCveOnly] = useState(false);
  const [q, setQ] = useState("");
  const [shown, setShown] = useState(STEP);
  const [older, setOlder] = useState({ items: [], more: true, busy: false, err: "" });

  const all = useMemo(() => {
    if (!ready) return [];
    const base = domesticItems(data);
    const have = new Set(base.flatMap((n) => n.keys));
    const extra = older.items.filter((r) => !have.has("rss:" + r.feed + ":" + r.id))
      .map((r) => ({ older: true, key: "rss:" + r.feed + ":" + r.id, keys: ["rss:" + r.feed + ":" + r.id], srcs: [r.feed], title: r.title, date: r.date,
        link: r.link, links: [["KNVD 원문", r.link]], body: r.body || "", cves: r.cves || [], kind: r.feed === "knvd-vuln" ? "vuln" : "notice", cvss: r.cvss, sev: r.sev }));
    return base.concat(extra).sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
  }, [data, ready, older.items]);

  const qq = q.trim().toLowerCase();
  const from = daysAgo(range);
  const arr = all.filter((n) => (n.date >= from || (range >= 180 && n.older)) && (src === "all" || n.srcs.includes(src) || (src === "knvd" && n.srcs.some((s) => s !== "kisa")))
    && (!cveOnly || n.cves.length) && (!stackOnly || mine(n, "kisa"))
    && (!qq || (n.title + " " + n.body + " " + n.cves.join(" ") + " " + n.vendor).toLowerCase().includes(qq)));
  const reset = (fn) => { fn(); setShown(STEP); setOlder({ items: [], more: true, busy: false, err: "" }); };

  const loadOlder = () => {
    const last = all.filter((n) => n.srcs.some((s) => s !== "kisa")).pop();
    const p = new URLSearchParams({ limit: "50", group: "knvd" });
    if (src !== "all" && src !== "kisa" && src !== "knvd") p.set("feed", src);
    if (last) p.set("before", last.rss ? last.rss.at : last.date + "T00:00:00+09:00");
    if (qq) p.set("q", q.trim());
    setOlder((o) => ({ ...o, busy: true, err: "" }));
    fetch("api/rss?" + p).then((r) => (r.ok ? r.json() : Promise.reject(new Error(r.status))))
      .then((r) => { setOlder((o) => ({ items: o.items.concat(r.items), more: r.more, busy: false, err: "" })); setShown((s) => s + r.items.length); })
      .catch(() => setOlder((o) => ({ ...o, busy: false, err: "이전 기록을 불러오지 못했습니다." })));
  };

  const m = data.meta;
  return (
    <FilterSection id="v-domestic" summary={[labelOf(RANGE, range), src !== "all" ? labelOf(SRC, src) : null].filter(Boolean)}>
      {(fbtn) => <>
        <PageHead title="국내 공지">KISA 보호나라 보안공지와 KNVD(보안취약점 정보포털)의 보안공지·공개 취약점을 한곳에 모았습니다. 두 곳에 같은 공지가 올라오면 한 줄로 합칩니다.</PageHead>
        <div className="toolbar">
          {fbtn}
          <Seg label="출처" opts={SRC} value={src} onPick={(v) => reset(() => setSrc(v))} />
          <Seg label="기간" opts={RANGE} value={range} onPick={(v) => reset(() => setRange(v))} />
          <Seg label="CVE" opts={[[false, "모든 공지"], [true, "CVE 있는 것만"]]} value={cveOnly} onPick={(v) => reset(() => setCveOnly(v))} />
          <input type="search" placeholder="제목, 본문, CVE, 벤더 검색" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
        </div>
        <div className="listhead">
          <span className="small muted">{ready ? "최근 " + range + "일 " + fmt(arr.length) + "건" + (m && m.kisaStatus === "failed" ? " · 보호나라를 이번에 가져오지 못해 이전 목록을 보여 줍니다" : "") : ""}</span>
          <span className="flt"><StackToggle /></span>
        </div>
        <ul className="list">
          {!ready && <li className="empty">{loadMsg}</li>}
          {ready && !arr.length && <li className="empty">조건에 맞는 공지가 없습니다.</li>}
          {arr.slice(0, shown).map((n) => <DomItem key={n.key} n={n} done={isDone(n, done)} />)}
        </ul>
        <div className="more">
          {arr.length > shown
            ? <button className="btn ghost" type="button" onClick={() => setShown((s) => s + STEP)}>더 보기 ({fmt(arr.length - shown)}건 남음)</button>
            : ready && range >= 180 && src !== "kisa" && older.more && (
              <button className="btn ghost" type="button" disabled={older.busy} onClick={loadOlder}>{older.busy ? "불러오는 중…" : "이전 KNVD 기록 더 불러오기"}</button>
            )}
          {older.err && <span className="small muted">{older.err}</span>}
        </div>
        <p className="muted small">보호나라 공지는 본문까지 읽어 영향 제품·버전·CVE를 뽑아 둡니다. KNVD는 30분마다 RSS를 읽어 모두 쌓고, 180일보다 오래된 글은 데이터베이스에서 불러옵니다.</p>
      </>}
    </FilterSection>
  );
}

function DomItem({ n, done }) {
  const { data, toggleDone } = useApp();
  const rel = useMemo(() => kisaRelated(data, n), [data, n]);
  const kevIds = useMemo(() => new Set(data.kev.map((k) => k.id)), [data.kev]);
  const kevHits = n.cves.filter((c) => kevIds.has(c));
  const feedLabel = (s) => (s === "kisa" ? "보호나라" : ((data.rss.feeds || []).find((f) => f.name === s) || {}).label || s);
  const lead = leadOf(n.body);
  const sevCls = kevHits.length ? "kev" : n.cvss >= 9 ? "crit" : n.cvss != null ? "info" : "kisa";
  return (
    <li className={"item" + (done ? " done" : "")}>
      <div className={"score " + sevCls}>
        {n.cvss != null ? <><b>{Number(n.cvss).toFixed(1)}</b><span>CVSS</span></> : <><b>{n.srcs.includes("kisa") ? "KISA" : "공지"}</b><span>{mmdd(n.date)}</span></>}
      </div>
      <div className="body">
        <div className="line1"><ExtLink href={n.link} className="prod">{n.title}</ExtLink><span className="date">{n.date}</span></div>
        {lead && <p className="ko">{lead}</p>}
        <div className="badges">
          <MineBadge it={n} kind="kisa" />
          {n.srcs.map((s) => <Badge key={s} cls="plain">{feedLabel(s)}</Badge>)}
          {KIND[n.kind] && n.srcs.includes("kisa") && <Badge cls="plain">{KIND[n.kind]}</Badge>}
          {n.sev && <Badge cls="plain">{n.sev}</Badge>}
          {kevHits.length > 0 && <Term k="kev" cls="exploit" n={kevHits.length} />}
          {!kevHits.length && rel.kev.length > 0 && <Badge cls="exploit">같은 벤더 KEV 30일 {rel.kev.length}건</Badge>}
          {rel.crit.length > 0 && <Badge cls="poc">즉시 위험 Critical {rel.crit.length}건</Badge>}
        </div>
        {n.cves.length > 0 && (
          <div className="act"><b>CVE</b>{n.cves.slice(0, 6).map((c) => <CveLink key={c} id={c} />)}{n.cves.length > 6 && <span className="muted small">외 {n.cves.length - 6}건</span>}</div>
        )}
        <div className="foot item-foot">
          {n.body && <details className="orig"><summary>본문 보기</summary><div className="orig-body"><Body body={n.body} /></div></details>}
          {n.links.map(([l, u]) => <ExtLink key={u} href={u}>{l} ↗</ExtLink>)}
          <label className="tog">
            <input type="checkbox" checked={done} onChange={(e) => n.keys.forEach((k) => toggleDone(k, e.target.checked))} />
            확인함
          </label>
        </div>
      </div>
    </li>
  );
}
