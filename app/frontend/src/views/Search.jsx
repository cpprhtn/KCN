import { useMemo, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { searchAll } from "../lib/search.js";
import { fmt } from "../lib/util.js";
import { CveLink, ExtLink, PageHead } from "../components/common.jsx";

const PER = 5;

export default function Search() {
  const { data, summary, ready, loadMsg, param: query, setView, setList, setPkg } = useApp();
  const groups = useMemo(() => (ready ? searchAll(data, summary, query) : []), [data, summary, ready, query]);
  const [open, setOpen] = useState({});
  const [older, setOlder] = useState({ q: "", items: null, busy: false, err: "" });
  const total = groups.reduce((s, g) => s + g.total, 0);

  // "전체 보기": carry the query into that tab's own filter
  const openTab = (g) => {
    if (g.view === "kev" || g.view === "critical") setList((s) => ({ ...s, q: query.toLowerCase(), hideDone: false, range: { kev: 90, critical: 90 } }));
    if (g.view === "pkg") setPkg((s) => ({ ...s, q: query, kind: g.items.some((x) => !x.title.includes("악성")) ? "adv" : "mal" }));
    setView(g.view);
  };
  const searchOlder = () => {
    setOlder({ q: query, items: null, busy: true, err: "" });
    fetch("api/rss?" + new URLSearchParams({ q: query, limit: "50" })).then((r) => (r.ok ? r.json() : Promise.reject(new Error(r.status))))
      .then((r) => setOlder({ q: query, items: r.items || [], busy: false, err: "" }))
      .catch(() => setOlder({ q: query, items: null, busy: false, err: "이전 기록을 검색하지 못했습니다." }));
  };

  return (
    <section>
      <PageHead title={query ? "“" + query + "” 검색 결과" : "검색"}>실제 악용·고위험 CVE·제품 업데이트·패키지·국내 공지·해외 소식·AI 요약을 한 번에 찾습니다. CVE 번호를 정확히 넣으면 바로 그 CVE 화면으로 갑니다.</PageHead>
      {!ready && <p className="empty">{loadMsg}</p>}
      {ready && query && !total && <p className="empty">불러온 데이터에서 찾지 못했습니다. 아래에서 과거 RSS 기록까지 찾아볼 수 있습니다.</p>}
      {groups.map((g) => {
        const all = open[g.key];
        return (
          <div key={g.key} className="panel sgroup">
            <div className="brief-top">
              <h2>{g.label} <span className="muted small">{fmt(g.total)}건</span></h2>
              <button className="btn ghost sm" type="button" onClick={() => openTab(g)}>이 목록에서 보기</button>
            </div>
            <ul className="tl-items">
              {(all ? g.items : g.items.slice(0, PER)).map((x) => <Hit key={x.id + x.title} x={x} />)}
            </ul>
            {g.items.length > PER && <button className="btn ghost sm" type="button" onClick={() => setOpen((o) => ({ ...o, [g.key]: !all }))}>{all ? "접기" : "나머지 " + (g.items.length - PER) + "건 더 보기"}</button>}
          </div>
        );
      })}
      {ready && query && (
        <div className="more">
          <button className="btn ghost" type="button" disabled={older.busy} onClick={searchOlder}>{older.busy ? "찾는 중…" : "과거 RSS 기록(KNVD·해외 소식 전체)에서도 찾기"}</button>
          {older.err && <span className="small muted">{older.err}</span>}
        </div>
      )}
      {older.items && older.q === query && (
        <div className="panel sgroup">
          <h2>과거 RSS 기록 <span className="muted small">{older.items.length}건{older.items.length >= 50 ? " (최근 50건)" : ""}</span></h2>
          <ul className="tl-items">
            {older.items.map((r) => <Hit key={r.feed + r.id} x={{ id: r.id, href: r.link, title: r.title, sub: r.feed, date: r.date, cves: r.cves }} />)}
          </ul>
        </div>
      )}
    </section>
  );
}

function Hit({ x }) {
  return (
    <li>
      <span className="muted small mono">{x.date}</span>
      {x.cve ? <a href={"#cve/" + encodeURIComponent(x.cve)} className="prod">{x.title}</a> : x.href ? <ExtLink href={x.href} className="prod">{x.title}</ExtLink> : <span className="prod">{x.title}</span>}
      {x.sub && <span className="muted">{x.sub.length > 160 ? x.sub.slice(0, 160) + "…" : x.sub}</span>}
      {(x.cves || []).slice(0, 3).map((c) => <CveLink key={c} id={c} />)}
    </li>
  );
}
