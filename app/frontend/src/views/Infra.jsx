import { useMemo, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { analyze, infraReport, infraUpdates, LAYERS, layerOf, SLA, todayChecks } from "../lib/infra.js";
import { copyText, cveHref, daysAgo, LS, cweName, enLead, fixText, fmt, groupText, host, koOf, lagText, pct } from "../lib/util.js";
import { Badge, CopyFallback, CveLink, DoneBox, ExtLink, PageHead, Seg, useFlash } from "../components/common.jsx";
import { HBars, TableView } from "../components/Charts.jsx";
import { MineBadge, StackToggle } from "../components/Stack.jsx";
import { Term } from "../components/Term.jsx";
import { Icon } from "../components/Icon.jsx";
import InfraAi, { aiChecks } from "./InfraAi.jsx";

const RANGE = [[30, "30일"], [90, "90일"]];
const PRI = [["all", "전체"], [0, "P0"], [1, "P1"], [2, "P2"], [3, "P3"]];
const STEP = 20;
const SLA_COLOR = ["var(--crit)", "var(--s2c)", "var(--s1c)", "var(--o2)"];
const EX_LABEL = { kev: "실제 악용", active: "악용 확인", poc: "PoC 공개", none: "악용 신호 없음" };

export default function Infra() {
  const { data, ready, loadMsg, done, mine, stackOnly, setView } = useApp();
  const [days, setDays] = useState(90);
  const [layer, setLayer] = useState("");
  const [pri, setPri] = useState("all");
  const [hideDone, setHideDone] = useState(true);
  const [shown, setShown] = useState(STEP);
  const [copyMsg, flash] = useFlash();
  const [fallback, setFallback] = useState("");

  const A = useMemo(() => (ready ? analyze(data, { days }) : null), [data, ready, days]);
  const queue = useMemo(() => {
    if (!A) return [];
    return A.rows.filter((r) => (!layer || r.layer === layer) && (pri === "all" || r.p === pri)
      && (!hideDone || !done[r.id]) && (!stackOnly || mine(r.it, r.kind)));
  }, [A, layer, pri, hideDone, done, stackOnly, mine]);
  const upd = useMemo(() => (ready ? infraUpdates(data, 30) : []), [data, ready]);
  const [aiDoc, setAiDoc] = useState(null);
  const checks = useMemo(() => {
    if (!A) return [];
    const base = todayChecks(data, A), ai = aiChecks(aiDoc);
    const r = base.findIndex((t) => t.level === 3);       // AI suggestions go before the routine items
    return r < 0 ? base.concat(ai) : [...base.slice(0, r), ...ai, ...base.slice(r)];
  }, [data, A, aiDoc]);
  const [checked, setChecked] = useTodayChecked();

  const pickLayer = (k) => { setLayer((cur) => (cur === k ? "" : k)); setShown(STEP); };
  const copy = async () => {
    const t = infraReport(data, A, checked, checks);
    try { await copyText(t); flash("복사했습니다"); setFallback(""); } catch { setFallback(t); }
  };

  if (!A) {
    return (
      <section id="v-infra">
        <PageHead title="인프라 분석">인프라 엔지니어를 위한 계층별 심층 분석입니다.</PageHead>
        <div className="card"><p className="muted">{loadMsg}</p></div>
      </section>
    );
  }

  const L = layer ? layerOf(layer) : null;
  const ls = layer ? A.layers.find((x) => x.key === layer) : null;

  return (
    <section id="v-infra">
      <PageHead title="인프라 분석">
        경계 장비·가상화·서버 OS·인증·백업 등 인프라 계층별로 실제 악용과 고위험 취약점을 묶어, 무엇을 언제까지 패치할지(SLA)와 패치 전 무엇으로 막을지까지 분석합니다.
      </PageHead>
      <div className="toolbar">
        <Seg label="기간" opts={RANGE} value={days} onPick={(v) => { setDays(v); setShown(STEP); }} />
        <span className="small muted">KEV {A.days}일 · CVSS 9.0+ {A.days}일 중 인프라 제품 {fmt(A.rows.length)}건</span>
        <button className="btn ghost sm" type="button" onClick={copy} style={{ marginLeft: "auto" }}>
          <Icon name="copy" />{copyMsg || "인프라 보고 복사"}
        </button>
      </div>
      {fallback && <CopyFallback text={fallback} />}

      <Kpis A={A} />

      <TodayChecks items={checks} checked={checked} onCheck={setChecked} />

      <InfraAi onDoc={setAiDoc} />

      <div className="igrid">
        <div className="card wide">
          <h3>계층별 위협 지도</h3>
          <p className="lead">
            {topLayerLead(A)}
          </p>
          <p className="why">행을 누르면 아래 패치 큐와 방어 체크리스트가 그 계층으로 좁혀집니다. 색이 진할수록 그 열에서 값이 큽니다. 추세는 최근 30일 KEV 등재를 직전 60일의 월평균과 비교합니다. 화면이 좁으면 표를 옆으로 밀어 보세요.</p>
          <LayerMatrix A={A} layer={layer} onPick={pickLayer} />
        </div>

        <div className="card">
          <h3>패치 SLA 분포</h3>
          <p className="lead">
            지금 기준으로 <b>24시간 안</b>에 처리할 항목이 <b>{A.kpi.p0}건</b>, <b>72시간 안</b>이 <b>{A.kpi.p1}건</b>입니다.
          </p>
          <div className="sla">
            {A.sla.map((s) => (
              <button key={s.p} type="button" className="sla-row" aria-pressed={pri === s.p} onClick={() => { setPri(pri === s.p ? "all" : s.p); setShown(STEP); }}>
                <span className="sla-l"><i style={{ background: SLA_COLOR[s.p] }} />{s.label}</span>
                <span className="sla-n">{fmt(s.n)}</span>
                <span className="sla-d">{s.desc}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="card">
          <h3>공개에서 악용까지</h3>
          <p className="lead">
            {A.kpi.lagMedian != null
              ? <>인프라 KEV는 CVE 공개 후 <b>중간값 {A.kpi.lagMedian}일</b> 만에 실제 악용이 확인됐습니다. 정기 패치 주기(30일)보다 짧은 계층은 긴급 패치 절차가 필요합니다.</>
              : "공개일을 알 수 있는 인프라 KEV가 아직 없습니다."}
          </p>
          <LagBars A={A} />
        </div>

        <div className="card">
          <h3>공격 유형 (악용 신호 있는 항목)</h3>
          <p className="why">CWE를 공격 방식으로 묶었습니다. 인증 우회가 많으면 패치 전 관리 인터페이스 접근 제한이, 메모리 손상이 많으면 즉시 패치 외에 대안이 적다는 뜻입니다.</p>
          {A.attack.length ? <HBars rows={A.attack} total={A.attack.reduce((s, x) => s + x.count, 0)} /> : <p className="muted small">해당 없음</p>}
        </div>

        <div className="card">
          <h3>공격 경로</h3>
          <p className="why">CVSS 벡터의 공격 위치(AV)와 필요 권한(PR)입니다. "네트워크 · 인증 없음"은 노출돼 있으면 바로 뚫리는 항목입니다.</p>
          <HBars rows={A.vector} total={A.rows.length} />
        </div>

        <div className="card">
          <h3>반복 악용 벤더 (KEV)</h3>
          <p className="why">같은 벤더가 반복해서 오르면 일회성 패치보다 노출 축소·교체 계획을 검토할 시점입니다.</p>
          {A.vendors.length ? <HBars rows={A.vendors} /> : <p className="muted small">해당 없음</p>}
        </div>

        <div className="card">
          <h3>침해 흔적 점검 대상</h3>
          <p className="why">CISA가 침해 여부 확인을 권고했거나 랜섬웨어에 쓰인 인프라 취약점입니다. 패치했어도 이미 들어와 있을 수 있습니다.</p>
          {A.forensic.length ? (
            <ul className="mini">
              {A.forensic.slice(0, 8).map((r) => (
                <li key={r.id}>
                  <CveLink id={r.id} /> <span>{[r.it.vendor, r.it.product].filter(Boolean).join(" · ")}</span>
                  {r.it.forensic && <Term k="forensic" cls="rw" />}{r.it.ransomware === "Known" && <Term k="ransomware" cls="rw" />}
                </li>
              ))}
              {A.forensic.length > 8 && <li className="muted small">그 외 {A.forensic.length - 8}건</li>}
            </ul>
          ) : <p className="muted small">해당 없음</p>}
        </div>
      </div>

      <h2 className="sec-h" id="infra-queue">패치 우선순위 큐</h2>
      <div className="flt">
        <span className="lab">계층</span>
        <button className="fchip" type="button" aria-pressed={!layer} onClick={() => pickLayer("")}>전체</button>
        {A.layers.filter((l) => l.total).map((l) => (
          <button key={l.key} className="fchip" type="button" aria-pressed={layer === l.key} onClick={() => pickLayer(l.key)}>{l.short} {l.total}</button>
        ))}
      </div>
      <div className="listhead">
        <Seg label="우선순위" opts={PRI} value={pri} onPick={(v) => { setPri(v); setShown(STEP); }} />
        <span className="flt">
          <span className="small muted">{fmt(queue.length)}건</span>
          <StackToggle />
          <label className="tog"><input type="checkbox" checked={hideDone} onChange={(e) => setHideDone(e.target.checked)} /> 확인한 항목 숨기기</label>
        </span>
      </div>

      {L && <Harden L={L} s={ls} />}

      <ul className="list">
        {!queue.length && <li className="empty">조건에 맞는 항목이 없습니다.</li>}
        {queue.slice(0, shown).map((r) => <Row key={r.id} r={r} />)}
      </ul>
      {queue.length > shown && (
        <div className="more"><button className="btn ghost" type="button" onClick={() => setShown(shown + STEP)}>더 보기 ({queue.length - shown}건 남음)</button></div>
      )}

      {!L && (
        <details className="card harden-all">
          <summary><h3>계층별 방어 체크리스트 (패치 전 임시 조치)</h3></summary>
          <div className="igrid">
            {LAYERS.map((l) => <Harden key={l.key} L={l} s={A.layers.find((x) => x.key === l.key)} compact />)}
          </div>
        </details>
      )}

      <h2 className="sec-h">인프라 제품 보안 업데이트 (30일)</h2>
      <ul className="list">
        {!upd.length && <li className="empty">최근 30일 인프라 제품 업데이트 묶음이 없습니다.</li>}
        {upd.filter((x) => !layer || x.layer === layer).slice(0, 12).map(({ g, layer: lk }) => (
          <li key={g.gid} className="item upd-mini">
            <div className="score crit"><b>{g.maxScore.toFixed(1)}</b><span>최고</span></div>
            <div className="body">
              <div className="line1">
                <span className="prod">{g.vendor}</span>
                <Badge cls="info">{layerOf(lk).short}</Badge>
                <span className="date">{g.date}</span>
              </div>
              <p className="ko">{groupText(data, g).t}</p>
              <div className="badges">
                {g.kev.length > 0 && <Term k="kev" cls="rw" n={g.kev.length} />}
                {g.nRemote > 0 && <Badge cls="plain">원격·무인증 {g.nRemote}건</Badge>}
                {(g.refs || []).slice(0, 2).map((u) => <ExtLink key={u} href={u}>{host(u) + " ↗"}</ExtLink>)}
              </div>
            </div>
          </li>
        ))}
      </ul>
      {upd.length > 0 && <div className="more"><button className="btn ghost" type="button" onClick={() => setView("upd")}>제품 업데이트 전체 보기</button></div>}

      <p className="muted small">
        계층 분류는 벤더·제품명 키워드로 추정합니다(경계 장비는 KCN 전체와 같은 기준). Windows는 클라이언트 취약점도 서버에 함께 적용되는 경우가 많아 "서버 OS"로 묶었습니다.
        SLA는 KEV·SSVC 악용 상태, 인증 없는 원격(AV:N/PR:N/UI:N), 외부 노출 계층, 랜섬웨어, SSVC 자동화, EPSS 10% 이상을 조합한 KCN 기준이며 조직의 패치 정책에 맞게 조정하세요.
        브라우저·오피스·모바일처럼 인프라가 아닌 제품은 이 화면에서 빠집니다.
      </p>
    </section>
  );
}

function Kpis({ A }) {
  const k = A.kpi;
  const tiles = [
    ["P0 · 24시간", k.p0, "악용 중 + 외부 노출", k.p0 ? "crit" : "ok"],
    ["P1 · 72시간", k.p1, "그 밖의 실제 악용·PoC+원격", k.p1 ? "warn" : "ok"],
    ["KEV 신규 7일", k.kev7, "30일 " + k.kev30 + "건", k.kev7 ? "warn" : ""],
    ["경계 장비 악용 30일", k.edgeKev30, "VPN·방화벽·라우터", k.edgeKev30 ? "crit" : "ok"],
    ["침해 흔적 점검", k.forensic, "CISA 포렌식 권고", k.forensic ? "warn" : ""],
    ["랜섬웨어 연관", k.ransomware, "백업·격리 점검", k.ransomware ? "crit" : ""],
  ];
  return (
    <div className="kpis">
      {tiles.map(([l, n, s, c]) => (
        <div key={l} className={"kpi " + c}>
          <span className="kpi-l">{l}</span>
          <b className="kpi-n">{fmt(n)}</b>
          <span className="kpi-s">{s}</span>
        </div>
      ))}
    </div>
  );
}

function topLayerLead(A) {
  const act = A.layers.filter((l) => l.kev).sort((a, b) => b.kev - a.kev || b.p0 - a.p0);
  if (!act.length) return "최근 " + A.days + "일 인프라 계층에서 실제 악용이 확인된 취약점이 없습니다.";
  const t = act[0], rising = A.layers.filter((l) => l.kev30 >= 2 && l.kev30 > l.kevPrevAvg30 * 1.5);
  return (
    "실제 악용이 가장 많은 계층은 " + t.label + "(" + t.kev + "건)입니다" +
    (act[1] ? ", 다음은 " + act[1].label + "(" + act[1].kev + "건)" : "") + "." +
    (rising.length ? " 최근 30일 급증: " + rising.map((l) => l.short + " " + l.kev30 + "건").join(", ") + "." : "")
  );
}

function heat(v, max) {
  if (!v || !max) return undefined;
  const a = 0.12 + 0.55 * (v / max);
  return { background: "color-mix(in srgb, var(--crit) " + Math.round(a * 100) + "%, transparent)" };
}

function LayerMatrix({ A, layer, onPick }) {
  const cols = [
    ["kev", "실제 악용"], ["kev30", "악용 30일"], ["crit14", "신규 9.0+"], ["rce", "원격 무인증"],
    ["sig", "악용 신호"], ["ransomware", "랜섬 웨어"], ["p0", "P0"], ["p1", "P1"],
  ];
  const rows = A.layers.filter((l) => l.total);
  const max = Object.fromEntries(cols.map(([k]) => [k, Math.max(0, ...rows.map((r) => r[k]))]));
  if (!rows.length) return <p className="muted small">인프라 제품 항목이 없습니다.</p>;
  return (
    <>
      <div className="tw matrix-wrap">
        <table className="matrix">
          <thead>
            <tr><th>계층 · 주요 벤더</th>{cols.map(([k, l]) => <th key={k} className="n">{l}</th>)}<th className="n">추세</th><th className="n">최고 EPSS</th></tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key} className={layer === r.key ? "sel" : undefined} tabIndex={0} onClick={() => onPick(r.key)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(r.key); } }}>
                <td className="lay"><span>{r.label}</span>{r.vendors.length > 0 && <small title={r.vendors.map((v) => v.label).join(", ")}>{r.vendors.map((v) => v.label).join(", ")}</small>}</td>
                {cols.map(([k]) => <td key={k} className="n" style={heat(r[k], max[k])}>{r[k] || "·"}</td>)}
                <td className="n">{trend(r)}</td>
                <td className="n">{r.maxEpss ? pct(r.maxEpss, 1) + "%" : "·"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <TableView head={["계층", "전체", "실제 악용", "30일", "원격·무인증", "P0", "P1", "침해 점검"]}
        rows={rows.map((r) => [r.label, r.total, r.kev, r.kev30, r.rce, r.p0, r.p1, r.forensic])} />
    </>
  );
}

function trend(r) {
  if (!r.kev30 && !r.kevPrevAvg30) return "·";
  if (r.kev30 > r.kevPrevAvg30 * 1.5 && r.kev30 >= 2) return "▲ 급증";
  if (r.kev30 < r.kevPrevAvg30 * 0.5) return "▼ 감소";
  return "→ 비슷";
}

function LagBars({ A }) {
  const rows = A.layers.filter((l) => l.lagKnown).sort((a, b) => a.lagMedian - b.lagMedian);
  if (!rows.length) return <p className="muted small">해당 없음</p>;
  const max = Math.max(30, ...rows.map((r) => Math.min(r.lagMedian, 365)));
  return (
    <div className="hb">
      {rows.map((r) => (
        <div className="hb-row" key={r.key} title={"KEV " + r.lagKnown + "건 중 7일 이내 " + r.lagFast + "건"}>
          <span className="hb-l">{r.label}</span>
          <span className="hb-t"><span className="hb-b" style={{ width: (Math.min(r.lagMedian, 365) / max) * 100 + "%", background: r.lagMedian <= 30 ? "var(--crit)" : "var(--s1c)" }} /></span>
          <span className="hb-v">{r.lagMedian > 365 ? (r.lagMedian / 365).toFixed(1) + "년" : r.lagMedian + "일"}</span>
        </div>
      ))}
      <p className="src">빨간 막대: 중간값이 30일 이하(정기 패치를 기다리면 늦음). 오래된 취약점이 뒤늦게 악용되는 경우도 많아 중간값이 길게 나올 수 있습니다.</p>
    </div>
  );
}

function Harden({ L, s, compact }) {
  return (
    <div className={"card harden" + (compact ? "" : " wide")}>
      <h3>{L.label} · 패치 전 임시 조치</h3>
      {s && !compact && (
        <p className="lead">
          이 계층: 전체 <b>{s.total}건</b>, 실제 악용 <b>{s.kev}건</b>, 원격·무인증 <b>{s.rce}건</b>, P0 <b>{s.p0}건</b>
          {s.lagMedian != null && <>, 공개→악용 중간값 <b>{s.lagMedian}일</b></>}.
        </p>
      )}
      <ul className="check">{L.harden.map((h) => <li key={h}>{h}</li>)}</ul>
    </div>
  );
}

function Row({ r }) {
  const { data, done } = useApp();
  const it = r.it, ko = koOf(data, it.id), en = enLead(it);
  const fix = fixText(it.fix);
  const cwe = (it.cwes && it.cwes[0]) || it.cwe;
  return (
    <li className={"item infra-row" + (done[r.id] ? " done" : "")}>
      <div className={"score pri p" + r.p}><b>P{r.p}</b><span>{SLA[r.p].label.split("· ")[1]}</span></div>
      <div className="body">
        <div className="line1">
          <CveLink id={it.id} />
          <span className="prod">{[it.vendor, it.product].filter((x) => x && x !== "n/a").join(" · ")}</span>
          <Badge cls="info">{layerOf(r.layer).short}</Badge>
          <span className="date">{r.kind === "kev" ? "KEV 등재 " + it.added : "공개 " + it.published}</span>
        </div>
        <p className={ko ? "ko" : "ko-en"} title={ko && en ? en : undefined}>{ko || en}</p>
        <div className="badges">
          <MineBadge it={it} kind={r.kind} />
          <Badge cls={r.ex === "kev" || r.ex === "active" ? "rw" : r.ex === "poc" ? "poc" : "info"}>{EX_LABEL[r.ex]}</Badge>
          {r.why.filter((w) => !/^(KEV|SSVC|PoC)/.test(w)).map((w) => <Badge key={w} cls="plain">{w}</Badge>)}
          {it.forensic && <Term k="forensic" cls="rw" />}
        </div>
        <dl className="triage">
          {it.score != null && <div><dt>CVSS</dt><dd>{Number(it.score).toFixed(1)}{it.vector ? <span className="mono vec"> {it.vector.replace(/^CVSS:[\d.]+\//, "")}</span> : null}</dd></div>}
          {cwe && <div><dt>약점</dt><dd>{cweName(cwe)} · {r.attack}</dd></div>}
          {it.lagDays != null && <div><dt>악용 속도</dt><dd>{lagText(it.lagDays)}</dd></div>}
          {it.techImpact && <div><dt>SSVC</dt><dd>{"영향 " + (it.techImpact === "total" ? "전체 장악" : "부분") + (it.automatable ? " · 자동화 " + (it.automatable === "yes" ? "가능" : "불가") : "")}</dd></div>}
          {fix && <div><dt>버전</dt><dd>{fix}</dd></div>}
          {it.action && <div><dt>CISA 조치</dt><dd>{it.action}{it.due ? " (미 연방기관 기한 " + it.due + ")" : ""}</dd></div>}
        </dl>
        <div className="foot item-foot">
          {(it.refs || []).slice(0, 2).map((u) => <ExtLink key={u} href={u}>{host(u) + " 공지 ↗"}</ExtLink>)}
          <a href={cveHref(it.id)}>상세 보기</a>
          <DoneBox id={it.id} />
        </div>
      </div>
    </li>
  );
}

// Ticks for today's checklist, kept in this browser and cleared when the date changes.
function useTodayChecked() {
  const today = daysAgo(0);
  const [st, setSt] = useState(() => {
    const v = LS.get("kcn.infraToday", null);
    return v && v.day === today ? v : { day: today, ids: {} };
  });
  const ids = st.day === today ? st.ids : {};
  const set = (id, on) => {
    const n = { day: today, ids: { ...ids } };
    if (on) n.ids[id] = Date.now(); else delete n.ids[id];
    LS.set("kcn.infraToday", n); setSt(n);
  };
  return [ids, set];
}

const LV = [["p0", "긴급"], ["p1", "72시간"], ["p2", "확인"], ["p3", "일상"]];

function TodayChecks({ items, checked, onCheck }) {
  const n = items.filter((t) => checked[t.id]).length;
  const today = new Date().toLocaleDateString("ko-KR", { month: "long", day: "numeric", weekday: "short" });
  return (
    <div className="card today-checks">
      <div className="tc-head">
        <h3>오늘 점검할 것 · {today}</h3>
        <span className="small muted">{n} / {items.length} 완료</span>
      </div>
      <p className="why">긴급 패치(P0)·72시간 패치(P1), 침해 흔적 점검, 최근 3일 인프라 업데이트 공지, 오늘 받은 AI 심층 분석의 제안, 일상 점검 순서입니다. 체크는 이 브라우저에 오늘 날짜로만 저장되고, 내일이 되면 새로 시작합니다. 항목을 펼치면 점검 순서가 나옵니다.</p>
      <div className="tc-bar" aria-hidden="true"><span style={{ width: (items.length ? (n / items.length) * 100 : 0) + "%" }} /></div>
      <ul className="tc-list">
        {items.map((t) => (
          <li key={t.id} className={checked[t.id] ? "on" : undefined}>
            <input type="checkbox" aria-label={t.title + " 완료"} checked={!!checked[t.id]} onChange={(e) => onCheck(t.id, e.target.checked)} />
            <details>
              <summary>
                <span className={"tc-lv " + LV[t.level][0]}>{t.ai ? "AI 제안" : LV[t.level][1]}</span>
                <span className="tc-t">{t.title}</span>
                {t.due && <span className={"tc-due" + (t.overdue ? " late" : "")}>{t.overdue ? "기한 " + t.overdue + "일 초과" : "기한 " + t.due}</span>}
              </summary>
              {t.detail && <p className="small muted">{t.detail}{t.cve && <> · <a href={cveHref(t.cve)}>{t.cve}</a></>}</p>}
              {t.steps && <ol>{t.steps.map((x) => <li key={x}>{x}</li>)}</ol>}
            </details>
          </li>
        ))}
      </ul>
    </div>
  );
}
