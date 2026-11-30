import { useEffect, useMemo, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { collectCve } from "../lib/cvedetail.js";
import { cweName, fixLines, isRce, koOf, REF_LINKS } from "../lib/util.js";
import { Badge, DoneBox, ExtLink, PageHead } from "../components/common.jsx";
import { MineBadge } from "../components/Stack.jsx";
import { Term } from "../components/Term.jsx";
import { slotLabel } from "./AiHistory.jsx";

const pct = (x) => (x * 100 >= 10 ? (x * 100).toFixed(0) : (x * 100).toFixed(1)) + "%";

export default function CveDetail() {
  const { data, summary, ready, loadMsg, param, mode } = useApp();
  const id = (param || "").toUpperCase();
  const d = useMemo(() => (ready ? collectCve(data, summary, id) : null), [data, summary, ready, id]);
  const [older, setOlder] = useState([]);

  // Posts older than the snapshot live only in the database.
  useEffect(() => {
    setOlder([]);
    if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return;
    let alive = true;
    fetch("api/rss?" + new URLSearchParams({ q: id, limit: "50" })).then((r) => (r.ok ? r.json() : { items: [] }))
      .then((r) => { if (alive) setOlder(r.items || []); }).catch(() => {});
    return () => { alive = false; };
  }, [id]);

  if (!ready) return <section><p className="empty">{loadMsg}</p></section>;
  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return <section><PageHead title="CVE">CVE 번호 형식이 아닙니다.</PageHead></section>;

  const { info, kev, ghsa, upd, kisa, points, timeline } = d;
  const ko = koOf(data, id);
  const seen = new Set([...d.knvd, ...d.intel].map((r) => r.feed + ":" + r.id));
  const posts = [...d.knvd, ...d.intel, ...older.filter((r) => !seen.has(r.feed + ":" + r.id))];
  const feeds = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f]));
  const exploited = !!kev || (info && info.exploitation === "active");
  const fixes = info ? fixLines(info.fix) : [];

  return (
    <section className="cve-page">
      <PageHead title={id}>{info ? [info.vendor, info.product].filter((x) => x && x !== "n/a").join(" · ") || "제품 정보 없음" : d.found ? "관련 글만 있는 CVE입니다." : "KCN이 모은 데이터에는 없는 CVE입니다. 아래 외부 링크에서 확인하세요."}</PageHead>

      {info && (
        <div className="panel cve-head">
          <div className="badges">
            <MineBadge it={info} kind="cve" />
            {kev && <Term k="kev" cls="exploit" />}
            {!kev && info.exploitation === "active" && <Term k="active" cls="exploit" />}
            {!exploited && /poc/.test(info.exploitation || "") && <Term k="poc" cls="poc" />}
            {kev && kev.ransomware === "Known" && <Term k="ransomware" cls="exploit" />}
            {info.score != null && <Term k="cvss" cls="info" v={info.score} />}
            {info.epss != null && <Term k="epss" cls="info">{(mode === "dev" ? "30일 내 공격 가능성 " : "EPSS ") + pct(info.epss) + " (상위 " + Math.max(0.1, (1 - info.epssP) * 100).toFixed(1) + "%)"}</Term>}
            {isRce(info) && <Term k="rce" cls="info" />}
            {info.edge && <Term k="edge" cls="info" />}
            {info.cwe && <Badge cls="info">{cweName(info.cwe)}</Badge>}
          </div>
          {(ko || info.summary) && <p className={ko ? "ko" : "ko-en"}>{ko || info.summary}</p>}
          {ko && info.summary && <details className="orig"><summary>영문 원문</summary><p className="desc">{info.summary}</p></details>}
          {info.vector && <div className="small muted mono vec">{info.vector}</div>}
        </div>
      )}

      {(kev || fixes.length > 0 || ghsa.length > 0) && (
        <div className="panel">
          <h2>해야 할 일</h2>
          <ul className="todo">
            {kev && kev.action && <li><b>CISA 필수 조치</b><span className="ko-en">{kev.action}</span></li>}
            {kev && kev.forensic && <li><b>침해 흔적 점검</b><span>CISA가 패치와 함께 침해 여부 점검을 권고한 취약점입니다.</span></li>}
            {fixes.map((t) => <li key={t}><b>버전</b><span className="mono">{t}</span></li>)}
            {ghsa.flatMap((x) => (x.p || []).map((p) => (
              <li key={x.id + p.n}><b>{p.e}</b><span className="mono">{p.n + (p.fix && p.fix.length ? " " + p.fix.join(" / ") + " 이상으로" : " 수정 버전 미공개")}</span></li>
            )))}
            {info && info.refs.map((u) => <li key={u}><b>벤더 공지</b><ExtLink href={u}>{u.replace(/^https?:\/\//, "").slice(0, 80)} ↗</ExtLink></li>)}
          </ul>
        </div>
      )}

      {timeline.length > 0 && (
        <div className="panel">
          <h2>경과</h2>
          <ol className="cve-tl">
            {timeline.map((t, i) => <li key={i}><span className="mono small">{t.date}</span><span className={"tag2 " + t.cls}>{t.text}</span></li>)}
          </ol>
        </div>
      )}

      {(posts.length > 0 || kisa.length > 0 || upd.length > 0 || points.length > 0) && (
        <div className="panel">
          <h2>이 CVE를 다룬 곳</h2>
          <ul className="tl-items">
            {points.map((p, i) => <li key={"ai" + i}><span className="tag2 info">AI 요약{summary && summary.slot ? " · " + slotLabel(summary.slot) : ""}</span><span className="prod">{p.title}</span><span className="muted">{p.text}</span></li>)}
            {kisa.map((k) => <li key={k.ntt}><span className="tag2 info">KISA</span><ExtLink href={k.url}>{k.title}</ExtLink><span className="muted small">{k.date}</span></li>)}
            {posts.map((r) => <li key={r.feed + r.id}><span className="tag2 info">{(feeds[r.feed] || {}).label || r.feed}</span><ExtLink href={r.link}>{koOf(data, "rss:" + r.feed + ":" + r.id + ":t") || r.title}</ExtLink><span className="muted small">{r.date}</span></li>)}
            {upd.map(({ g }) => <li key={g.gid}><span className="tag2 info">제품 업데이트</span><a href="#upd">{g.vendor} 보안 업데이트 · CVE {g.count || g.cves.length}건</a><span className="muted small">{g.date}</span></li>)}
          </ul>
        </div>
      )}

      <div className="panel">
        <h2>외부에서 더 보기</h2>
        <div className="foot">{REF_LINKS.map(([u, l]) => <ExtLink key={l} href={u + encodeURIComponent(id)}>{l} ↗</ExtLink>)}</div>
        {d.found && <div className="foot"><DoneBox id={id} /></div>}
      </div>
    </section>
  );
}
