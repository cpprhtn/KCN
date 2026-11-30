import { useMemo, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { computeVerdict, reportText } from "../lib/verdict.js";
import { copyText, daysAgo, dayLabel, enName, groupText, hasSig, isRce, kisaRelated, koOf } from "../lib/util.js";
import { Icon } from "../components/Icon.jsx";
import { Badge, CopyFallback, CveLink, ExtLink, GroupAction, ItemAction, useFlash } from "../components/common.jsx";
import { MineCard } from "../components/Stack.jsx";
import { stackHits, stackSize } from "../lib/stack.js";
import { slotLabel, SummaryBody } from "./AiHistory.jsx";
import { groupOf, leadOf, rssText } from "./Knvd.jsx";
import { domesticItems } from "../lib/domestic.js";

export default function Brief() {
  const { data, ready, done, mode } = useApp();
  const v = useMemo(() => (ready ? computeVerdict(data, done) : null), [data, ready, done]);
  // the same call without the 확인함 filter: checking an item must not make it reappear in the AI card or timeline
  const vAll = useMemo(() => (ready ? computeVerdict(data, {}) : null), [data, ready]);
  // ids/keys already in the verdict: the AI card and the timeline point back to it instead of repeating them
  const covered = useMemo(() => new Set(vAll ? vAll.all.flatMap((r) => (r.kind === "kisa" ? r.it.keys : [r.it.id])) : []), [vAll]);
  const week = (
    <div className="panel brief" key="week">
      <div className="brief-top"><h2>이번 주 새로 생긴 것</h2><span className="muted small">최근 7일 기록. 위 판정에 나온 항목은 줄여서 보여 줍니다.</span></div>
      <Timeline covered={covered} />
    </div>
  );
  if (mode === "dev") {
    // developers: my project and packages first, the security-ops verdict after
    return (
      <section id="v-brief">
        <div className="page-head"><h1>오늘</h1><p>내 프로젝트에 쓰는 패키지·프레임워크에 생긴 문제부터 보여 줍니다.</p></div>
        <DevStart />
        <MineCard />
        <AiCard devFirst covered={covered} />
        <DevPackages />
        <Verdict v={v} vAll={vAll} />
        {week}
        <div className="next">
          <a className="next-card" href="#pkg"><span className="muted small">목록 보기</span><span className="next-t">패키지 전체 <Icon name="arrow" /></span></a>
          <a className="next-card" href="#kev"><span className="muted small">목록 보기</span><span className="next-t">실제 악용 전체 <Icon name="arrow" /></span></a>
        </div>
      </section>
    );
  }
  return (
    <section id="v-brief">
      <div className="page-head"><h1>오늘</h1><p>실제 공격에 쓰이고 있는 것과 바로 위험한 것부터 보여 줍니다.</p></div>
      <Verdict v={v} vAll={vAll} />
      <MineCard />
      <AiCard covered={covered} />
      {week}
      <div className="next">
        <a className="next-card" href="#kev"><span className="muted small">목록 보기</span><span className="next-t">실제 악용 전체 <Icon name="arrow" /></span></a>
        <a className="next-card" href="#upd"><span className="muted small">목록 보기</span><span className="next-t">제품 업데이트 <Icon name="arrow" /></span></a>
      </div>
    </section>
  );
}

// ---------- developer mode
function DevStart() {
  return (
    <a className="panel dev-start" href="#scan">
      <span className="dev-start-t">내 프로젝트가 영향받는지 바로 확인 <Icon name="arrow" /></span>
      <span className="muted small">package.json, package-lock.json, requirements.txt, pyproject.toml, go.mod를 붙여넣으면 최근 고위험 취약점·악성 패키지와 대조합니다. 파일은 브라우저 밖으로 나가지 않습니다.</span>
    </a>
  );
}

// Last 7 days of package advisories that matter most (KEV, then Critical) and the notable malicious packages.
function DevPackages() {
  const { data, ready } = useApp();
  const since = daysAgo(7);
  const rows = useMemo(() => {
    if (!ready) return { adv: [], mal: [] };
    const adv = (data.pkg.ghsa || []).filter((x) => x.pub >= since && (x.kev || x.sev === "C"))
      .sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.epss || 0) - (a.epss || 0) || (a.pub < b.pub ? 1 : -1));
    const mal = (data.pkg.mal || []).filter((m) => m.pub >= since && (m.k === "compromised" || (m.k === "typosquat" && !m.fam)));
    return { adv, mal };
  }, [data, ready, since]);
  if (!ready || (!rows.adv.length && !rows.mal.length)) return null;
  return (
    <div className="panel">
      <div className="brief-top"><h2>이번 주 패키지 경보</h2><span className="muted small">최근 7일 GitHub 보안 권고 중 실제 악용·Critical과, 유명 패키지를 노린 악성 패키지</span></div>
      <ul className="tl-items">
        {rows.mal.slice(0, 5).map((m) => (
          <li key={m.id}><span className="tag2 exploit">악성 패키지</span><ExtLink href={"https://osv.dev/vulnerability/" + encodeURIComponent(m.id)} className="prod">{m.n}</ExtLink>
            <span className="muted">{m.e}{m.t ? " · " + m.t + " 이름 흉내" : m.k === "compromised" ? " · 계정 탈취 의심" : ""}</span></li>
        ))}
        {rows.adv.slice(0, 8).map((x) => (
          <li key={x.id}>
            <span className={"tag2 " + (x.kev ? "exploit" : "info")}>{x.kev ? "실제 악용" : "Critical"}</span>
            <span className="prod">{(x.p || []).map((p) => p.n).join(", ")}</span>
            <span className="muted">{(koOf(data, x.id) || x.s || "").slice(0, 120)}</span>
            {(x.p || [])[0] && (x.p[0].fix || []).length > 0 && <span className="b plain mono">{x.p[0].fix[0]} 이상</span>}
            {x.cve ? <CveLink id={x.cve} /> : <ExtLink href={"https://github.com/advisories/" + encodeURIComponent(x.id)} className="cve">{x.id}</ExtLink>}
          </li>
        ))}
      </ul>
      {rows.adv.length > 8 && <a className="muted small" href="#pkg">그 외 {rows.adv.length - 8}건은 패키지 목록에서 →</a>}
    </div>
  );
}

// ---------- verdict
// "확인함" on a verdict row: checking it drops the row from the verdict (computeVerdict skips done items).
function VDone({ it, kind }) {
  const { done, toggleDone } = useApp();
  const keys = kind === "kisa" ? it.keys : kind === "update" ? [it.gid] : [it.id];
  return (
    <label className="tog on-dark">
      <input type="checkbox" checked={keys.some((k) => done[k])} onChange={(e) => keys.forEach((k) => toggleDone(k, e.target.checked))} />
      확인함
    </label>
  );
}

function VRow({ pill, pillText, it, kind, why }) {
  const { data } = useApp();
  let body;
  if (kind === "kisa") {
    // a merged domestic notice (lib/domestic.js): KISA 보호나라 and/or KNVD
    const rel = kisaRelated(data, it);
    const lead = leadOf(it.body);
    body = <>
      <div className="v-line"><ExtLink href={it.link}>{it.title}</ExtLink><span className="date">{(it.srcs.includes("kisa") ? "KISA " : "KNVD ") + it.date}</span></div>
      <div className="ko">{lead || "원문에서 해당 제품·버전을 확인하세요."}</div>
      {rel.kev.length > 0 && <div className="ko-en">같은 벤더·CVE의 실제 악용(KEV) 최근 30일 {rel.kev.length}건</div>}
    </>;
  } else if (kind === "update") {
    const gt = groupText(data, it);
    body = <>
      <div className="v-line">
        <span className="prod">{it.vendor} 보안 업데이트</span>
        <span className="muted small">{(it.products || []).slice(0, 3).join(", ")}</span>
        <span className="date">공개 {it.date}</span>
      </div>
      <div className={gt.ko ? "ko" : "ko-en"}>{gt.t}</div>
      <GroupAction g={it} />
    </>;
  } else {
    const ko = koOf(data, it.id);
    body = <>
      <div className="v-line">
        <CveLink id={it.id} />
        <span className="prod">{[it.vendor, it.product].filter(Boolean).join(" · ")}</span>
        <span className="date">{kind === "kev" ? "KEV 등재 " + it.added : "공개 " + it.published}</span>
      </div>
      <div className={ko ? "ko" : "ko-en"}>{ko || enName(it)}</div>
      <ItemAction it={it} />
    </>;
  }
  return (
    <li>
      <span className={"pill " + pill}>{pillText}</span>
      <div className="v-body">{body}{why && <div className="v-why">근거: {why}</div>}<VDone it={it} kind={kind} /></div>
    </li>
  );
}

function Verdict({ v, vAll }) {
  const { data, ready, loadMsg, done, summary, stack, mine, mode } = useApp();
  const [flashMsg, flash] = useFlash();
  const [fallback, setFallback] = useState(null);

  const onCopy = () => {
    const hits = stackSize(stack) ? stackHits(data, mine, done) : [];
    const sm = summary && summary.status === "ok" ? summary : null;
    // the report covers the whole day, checked items included (marked), so reviewing first does not empty it
    const text = vAll ? reportText(data, vAll, { summary: sm, hits, mode, done }) : ""; if (!text) return;
    const fb = () => { setFallback(text); flash("아래에서 복사하세요"); };
    copyText(text).then(() => { setFallback(null); flash("복사했습니다"); }, fb);
  };
  const dateLabel = ready ? "오늘의 판정 · " + new Date(data.meta.generatedAt).toLocaleDateString("ko-KR", { month: "long", day: "numeric", weekday: "short" }) : "오늘의 판정";

  return (
    <div className="verdict" id="verdict" aria-labelledby="vHead">
      <div className="v-top">
        <div className="v-headwrap">
          <span className="v-date">{dateLabel}</span>
          <h2 className={"v-head" + (v ? " " + v.cls : "")} id="vHead">{v ? v.head : loadMsg}</h2>
          <p className="v-sub">{v ? v.sub : ""}</p>
        </div>
        <button className="icon-btn on-dark" type="button" aria-label="보고용으로 복사" title="보고용으로 복사" data-flash={flashMsg || undefined} onClick={onCopy}>
          <Icon name="copy" />
        </button>
      </div>
      <ul className="v-list">
        {v && v.shown.map((r) => <VRow key={r.kind + (r.it.id || r.it.key)} {...r} />)}
        {v && v.more.length > 0 && (
          <li className="v-old">
            <details>
              <summary>{v.more.length}건 더 보기</summary>
              <ul className="v-list">{v.more.map((r) => <VRow key={r.kind + (r.it.id || r.it.key)} {...r} />)}</ul>
            </details>
          </li>
        )}
      </ul>
      {fallback != null && <CopyFallback text={fallback} />}
    </div>
  );
}

// ---------- latest AI summary (ChatGPT)
function AiCard({ devFirst = false, covered }) {
  const { summary: sm } = useApp();
  if (!sm || sm.status !== "ok" || !sm.headline) return null;
  const at = new Date(sm.generatedAt);
  const stale = sm.date !== new Date().toLocaleDateString("sv-SE", { timeZone: "Asia/Seoul" });
  return (
    <div className="ai-card">
      <div className="ai-top">
        <span className="ai-label"><Icon name="spark" />AI 요약{sm.slot ? " · " + slotLabel(sm.slot) : ""}</span>
        <span className="ai-meta">{(stale ? sm.date + " 요약 · " : "") + at.toLocaleTimeString("ko-KR", { hour: "numeric", minute: "2-digit" }) + " 작성"}</span>
      </div>
      <SummaryBody sm={sm} devFirst={devFirst} covered={covered} />
      <p className="ai-note">KEV·CVE·KISA·KNVD와 해외 정부·제조사·익스플로잇·보안 뉴스, EPSS까지 수집한 데이터만 보고 ChatGPT가 분석한 요약입니다(매일 7시·12시·19시). 조치 전에 원문과 벤더 공지를 확인하세요. <a href="#ai">지난 요약 보기 →</a></p>
    </div>
  );
}

// ---------- weekly timeline
const EVL = { crit_active: ["악용 새로 확인", "hot"], crit_poc: ["PoC 새로 공개", "poc"], kev_ransomware: ["랜섬웨어 사용 확인", "hot"] };
const prodOf = (e) => [e.vendor, e.product].filter(Boolean).join(" · ");

function PocLines({ pocs }) {
  if (!pocs.length) return null;
  const line = (e) => <li key={"poc" + e.id}><span className="tag2 poc">PoC 새로 공개</span><CveLink id={e.id} /><span className="prod">{prodOf(e)}</span></li>;
  if (pocs.length <= 3) return pocs.map(line);
  const byV = {};
  pocs.forEach((e) => { const v = e.vendor || "기타"; (byV[v] = byV[v] || []).push(e); });
  const vs = Object.keys(byV).sort((a, b) => byV[b].length - byV[a].length);
  return (
    <li>
      <details className="poc">
        <summary>
          <span className="tag2 poc">PoC 새로 공개</span>
          {" " + pocs.length + "건 · " + vs.slice(0, 3).map((v) => v + " " + byV[v].length).join(", ") + (vs.length > 3 ? " 외 " + (vs.length - 3) + "곳" : "")}
        </summary>
        {vs.map((v) => {
          const prods = [...new Set(byV[v].map((e) => e.product).filter(Boolean))].slice(0, 4);
          return (
            <div className="pocv" key={v}>
              <b>{v + " "}</b>
              {prods.length > 0 && <span className="muted small">{prods.join(", ") + " "}</span>}
              {byV[v].slice(0, 6).map((e, i) => <span key={e.id}>{i ? " " : ""}<CveLink id={e.id} /></span>)}
              {byV[v].length > 6 && <span className="muted small">{" 외 " + (byV[v].length - 6) + "건"}</span>}
            </div>
          );
        })}
      </details>
    </li>
  );
}

function TimelineDay({ i, covered, domestic }) {
  const { data } = useApp();
  const d = daysAgo(i), lab = dayLabel(d);
  const evs = (data.changes.find((x) => x.date === d) || {}).items || [];
  const rows = [];
  let inVerdict = 0;   // items of this day already shown in the verdict above
  const seen = (k) => { if (covered.has(k)) { inVerdict++; return true; } return false; };

  data.kev.filter((v) => v.added === d && !seen(v.id)).forEach((v) => {
    const ko = koOf(data, v.id);
    rows.push(<li key={"kev" + v.id}><span className="tag2 kev">KEV 추가</span><CveLink id={v.id} /><span className="prod">{[v.vendor, v.product].join(" · ")}</span>{ko && <span className="muted">{ko}</span>}</li>);
  });
  const pocs = [];
  evs.forEach((e, j) => {
    const m = EVL[e.type]; if (!m) return;
    if (covered.has(e.id)) return;   // counted with its KEV/critical row
    if (e.type === "crit_poc") { pocs.push(e); return; }
    rows.push(<li key={"ev" + j}><span className={"tag2 " + m[1]}>{m[0]}</span><CveLink id={e.id} /><span className="prod">{prodOf(e)}</span></li>);
  });
  if (pocs.length) rows.push(<PocLines key="pocs" pocs={pocs} />);
  // domestic notices: KISA and KNVD copies of one notice are a single row (lib/domestic.js)
  const today = domestic.filter((n) => n.date === d);
  const domDay = today.filter((n) => !n.keys.some((k) => covered.has(k)));
  inVerdict += today.length - domDay.length;
  domDay.slice(0, 6).forEach((n) => {
    const rel = kisaRelated(data, n);
    rows.push(
      <li key={"dom" + n.key}>
        <span className="tag2 kisa">{n.srcs.includes("kisa") ? "KISA" : "KNVD"}</span>
        <ExtLink href={n.link}>{n.title}</ExtLink>
        {n.cvss != null && <Badge cls="plain">CVSS {n.cvss}</Badge>}
        {rel.kev.length > 0 && <Badge cls="kev">같은 벤더·CVE KEV {rel.kev.length}건</Badge>}
      </li>
    );
  });
  if (domDay.length > 6) rows.push(<li key="dommore"><span className="tag2">국내</span><a className="muted" href="#domestic">그 외 {domDay.length - 6}건</a></li>);
  // global intel: only entries that touch a KEV CVE or score 9+, the rest stay in the 해외 소식 tab
  const kevSet = new Set(data.kev.map((k) => k.id));
  const intelDay = data.rss.items.filter((r) => r.date === d && groupOf(data, r) === "intel");
  const intelKey = intelDay.filter((r) => r.cves.some((c) => kevSet.has(c)) || r.cvss >= 9).slice(0, 4);
  intelKey.forEach((r) => {
    const tx = rssText(data, r);
    const hit = r.cves.filter((c) => kevSet.has(c)).length;
    rows.push(<li key={"intel" + r.feed + r.id}><span className={"tag2 " + (hit ? "kev" : "kisa")}>해외</span><ExtLink href={r.link}>{tx.title}</ExtLink>{hit > 0 && <Badge cls="rw">KEV {hit}건</Badge>}{r.cvss != null && <Badge cls="plain">CVSS {r.cvss}</Badge>}</li>);
  });
  if (intelDay.length > intelKey.length) rows.push(<li key="intelmore"><span className="tag2">해외</span><a className="muted" href="#intel">해외 소식 {intelKey.length ? "그 외 " : ""}{intelDay.length - intelKey.length}건</a></li>);
  const ud = data.updates.filter((g) => g.date === d);
  const keyU = ud.filter((g) => g.kev.length || (g.maxScore >= 9 && g.nRemote) || koOf(data, g.gid))
    .sort((a, b) => (b.kev.length - a.kev.length) || (b.maxScore - a.maxScore)).slice(0, 4);
  keyU.forEach((g) => {
    rows.push(<li key={"u" + g.gid}><span className={"tag2 " + (g.kev.length ? "hot" : "kisa")}>업데이트</span><span className="prod">{g.vendor + " " + (g.products || []).slice(0, 2).join(", ")}</span><span className="muted">{groupText(data, g).t}</span></li>);
  });
  if (ud.length > keyU.length) {
    const restV = ud.filter((g) => !keyU.includes(g)).map((g) => g.vendor);
    rows.push(<li key="urest"><span className="tag2">업데이트</span><span className="muted">{"그 외 " + restV.length + "곳: " + restV.slice(0, 8).join(", ") + (restV.length > 8 ? " 등" : "")}</span></li>);
  }
  const cd = data.critical.filter((c) => c.published === d);
  const hotd = cd.filter((c) => isRce(c) && hasSig(c) && !seen(c.id));
  if (cd.length) {
    rows.push(
      <li key="crit">
        <span className={"tag2" + (hotd.length ? " poc" : "")}>신규 Critical</span>
        {cd.length + "건 공개" + (hotd.length ? ", 그중 즉시 위험 " + hotd.length + "건: " : "")}
        {hotd.slice(0, 2).map((c, j) => {
          const nm = [c.product, c.vendor].filter((v) => v && v !== "n/a")[0] || "";
          return <span key={c.id}>{j ? ", " : ""}<CveLink id={c.id} />{nm ? " " + nm : ""}</span>;
        })}
        {hotd.length > 2 ? " 외 " + (hotd.length - 2) + "건" : ""}
      </li>
    );
  }
  if (inVerdict) rows.unshift(<li key="inv" className="tl-inv"><a href="#brief" onClick={(e) => { e.preventDefault(); document.getElementById("verdict")?.scrollIntoView({ behavior: "smooth", block: "start" }); }}>↑ 위 판정에 나온 {inVerdict}건</a></li>);
  return (
    <div className="tl-day">
      <div className="tl-date">{lab.md}<small>{(i === 0 ? "오늘 " : i === 1 ? "어제 " : "") + lab.wd + "요일"}</small></div>
      <ul className="tl-items">{rows.length ? rows : <li className="tl-quiet">새로 생긴 항목 없음</li>}</ul>
    </div>
  );
}

// Today is open; the six days before fold into one "지난 6일" section.
function Timeline({ covered }) {
  const { data, ready, loadMsg } = useApp();
  const domestic = useMemo(() => (ready ? domesticItems(data) : []), [data, ready]);
  if (!ready) return <div className="tl"><p className="muted">{loadMsg}</p></div>;
  return (
    <div className="tl">
      <TimelineDay i={0} covered={covered} domestic={domestic} />
      <details className="tl-older">
        <summary>지난 6일 보기</summary>
        {[1, 2, 3, 4, 5, 6].map((i) => <TimelineDay key={i} i={i} covered={covered} domestic={domestic} />)}
      </details>
    </div>
  );
}
