import { useEffect, useRef, useState } from "react";
import { fmt, LS } from "../lib/util.js";
import { ExtLink, Seg } from "../components/common.jsx";
import { HBars } from "../components/Charts.jsx";
import { Icon } from "../components/Icon.jsx";

// AI 심층 분석: the web service searches NVD for Ceph·kernel·virtualization·network CVEs and has GPT analyse them,
// all inside one request (POST api/infra/ai). onDoc hands the result's checklist to the page's "오늘 점검할 것".
const nvdUrl = (id) => "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id);
const RISK = { high: ["p0", "위험 높음"], medium: ["p1", "주의"], low: ["p3", "낮음"] };
const PRI_CLS = { P0: "p0", P1: "p1", P2: "p2", P3: "p3" };
const TOPIC_SHORT = { ceph: "Ceph", kernel: "커널", virt: "가상화", network: "네트워크" };

async function getJson(url, opt) {
  const r = await fetch(url, { cache: "no-store", ...opt });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error || "HTTP " + r.status), { status: r.status, body: j });
  return j;
}

export default function InfraAi({ onDoc }) {
  const [meta, setMeta] = useState(null);       // GET response without doc
  const [doc, setDoc] = useState(null);
  const [sel, setSel] = useState(() => LS.get("kcn.infraAiTopics", ["ceph", "kernel", "virt", "network"]));
  const [days, setDays] = useState(() => LS.get("kcn.infraAiDays", 7));
  const [token, setToken] = useState(() => LS.get("kcn.infraToken", ""));
  const [busy, setBusy] = useState(false);
  const [sec, setSec] = useState(0);
  const [err, setErr] = useState("");
  const timer = useRef(0);

  const show = (d) => { setDoc(d); onDoc && onDoc(d); };
  const load = (id) => getJson("api/infra/ai" + (id ? "?id=" + id : ""))
    .then((j) => { const { doc: d, ...m } = j; setMeta(m); show(d); setErr(""); })
    .catch((e) => setErr("AI 분석 기록을 불러오지 못했습니다: " + e.message));
  useEffect(() => { load(); return () => clearInterval(timer.current); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = (k) => {
    const n = sel.includes(k) ? sel.filter((x) => x !== k) : [...sel, k];
    if (!n.length) return;
    setSel(n); LS.set("kcn.infraAiTopics", n);
  };

  const run = async () => {
    setBusy(true); setErr(""); setSec(0);
    const t0 = Date.now();
    timer.current = setInterval(() => setSec(Math.round((Date.now() - t0) / 1000)), 1000);
    try {
      const headers = { "Content-Type": "application/json" };
      if (token) headers["X-KCN-Token"] = token;
      const d = await getJson("api/infra/ai", { method: "POST", headers, body: JSON.stringify({ topics: sel, days }) });
      show(d);
      getJson("api/infra/ai?limit=20").then(({ doc: _d, ...m }) => setMeta(m)).catch(() => {});
    } catch (e) {
      setErr(e.status === 401 ? "토큰이 맞지 않습니다. 서버의 INFRA_AI_TOKEN 값을 입력하세요." : e.message);
    } finally {
      clearInterval(timer.current); setBusy(false);
    }
  };

  const topics = meta ? meta.topics : [];
  return (
    <div className="card wide ai-infra">
      <div className="tc-head">
        <h3><Icon name="spark" /> AI 심층 분석 · Ceph·리눅스 커널·가상화·네트워크</h3>
        {meta && meta.history.length > 0 && (
          <select aria-label="지난 분석" value={doc ? doc.id : ""} onChange={(e) => load(e.target.value)}>
            {meta.history.map((h) => (
              <option key={h.id} value={h.id}>
                {new Date(h.at).toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                {" · " + (h.params.topics || []).map((t) => TOPIC_SHORT[t] || t).join("·") + " " + h.params.days + "일"}
              </option>
            ))}
          </select>
        )}
      </div>
      <p className="why">
        요청하면 서버가 그 자리에서 NVD를 검색해 선택한 주제의 CVE를 받고, 커널 CVE는 서브시스템(net·netfilter·KVM·virtio·ceph 등)으로 분류한 뒤 EPSS를 붙여
        GPT에 분석을 맡깁니다. 결과가 나올 때까지 기다리는 동기 방식이라 1~3분 걸립니다
        {meta && meta.cooldownMin > 0 ? " (같은 주제·기간은 " + meta.cooldownMin + "분 동안 저장된 결과를 다시 보여 줍니다)" : ""}.
      </p>

      <div className="toolbar">
        <div className="flt">
          {topics.map((t) => (
            <button key={t.key} className="fchip" type="button" aria-pressed={sel.includes(t.key)} title={t.label} onClick={() => toggle(t.key)} disabled={busy}>
              {TOPIC_SHORT[t.key] || t.key}
            </button>
          ))}
        </div>
        <Seg label="기간" opts={(meta ? meta.days : [3, 7, 14, 30]).map((d) => [d, d + "일"])} value={days}
          onPick={(v) => { setDays(v); LS.set("kcn.infraAiDays", v); }} />
        {meta && meta.tokenRequired && (
          <input type="password" placeholder="분석 토큰" aria-label="분석 토큰" value={token} autoComplete="off"
            onChange={(e) => { setToken(e.target.value); LS.set("kcn.infraToken", e.target.value); }} />
        )}
        <button className="btn" type="button" onClick={run} disabled={busy || !meta || !meta.enabled}>
          {busy ? "분석 중… " + sec + "초" : "AI 분석 요청"}
        </button>
      </div>
      {meta && !meta.enabled && <p className="small muted">서버에 OPENAI_API_KEY가 없거나 INFRA_AI_ENABLED=false라 요청할 수 없습니다. 지난 결과만 볼 수 있습니다.</p>}
      {busy && (
        <p className="small muted ai-step" aria-live="polite">
          {sec < (meta && meta.nvdKey ? 8 : 45) ? "① NVD에서 CVE를 받는 중" + (meta && !meta.nvdKey ? " (API 키가 없어 요청 간격 6.5초)" : "") : "② GPT가 분석하는 중"} · 이 화면을 닫지 마세요
        </p>
      )}
      {err && <p className="ai-err">{err}</p>}
      {!doc && !busy && !err && <p className="muted small">아직 분석 결과가 없습니다. 주제와 기간을 고르고 "AI 분석 요청"을 누르세요.</p>}
      {doc && <Result d={doc} />}
    </div>
  );
}

function Result({ d }) {
  const s = d.stats || {};
  const errs = Object.keys(d.nvdErrors || {});
  return (
    <div className="ai-res">
      <p className="ai-meta small muted">
        {new Date(d.at || d.generatedAt).toLocaleString("ko-KR")} · {s.from} ~ {s.to} · NVD CVE {fmt(s.total || 0)}건 중 {fmt(s.sent || 0)}건 분석
        {" · 실제 악용 " + (s.kev || 0) + " · 원격·무인증 " + (s.remoteNoAuth || 0) + " · 점수 없음 " + (s.unscored || 0)}
        {" · " + d.model}{d.elapsedSec ? " · " + Math.round(d.elapsedSec) + "초" : ""}{d.cached ? " · 저장된 결과" : ""}
      </p>
      {errs.length > 0 && <p className="ai-err small">NVD 검색 일부 실패: {errs.join(", ")} — 이 주제는 빠졌을 수 있습니다.</p>}
      <p className="ai-head">{d.headline}</p>
      {d.overview && <p className="ko">{d.overview}</p>}

      {d.actions && d.actions.length > 0 && (
        <>
          <h4>지금 할 조치</h4>
          <ul className="ai-acts">
            {d.actions.map((a, i) => (
              <li key={i}>
                <span className={"tc-lv " + PRI_CLS[a.priority]}>{a.priority}</span>
                <span>{a.text}</span>
                {a.ids.map((id) => <ExtLink key={id} href={nvdUrl(id)} className="cve">{id}</ExtLink>)}
              </li>
            ))}
          </ul>
        </>
      )}

      {(d.topics || []).map((t) => (
        <section key={t.key} className="ai-topic">
          <h4><span className={"tc-lv " + RISK[t.risk][0]}>{RISK[t.risk][1]}</span> {TOPIC_SHORT[t.key]}{s.byTopic && s.byTopic[t.key] != null ? " · " + s.byTopic[t.key] + "건" : ""}</h4>
          {t.summary && <p className="small">{t.summary}</p>}
          {t.items.length > 0 && (
            <ul className="ai-items">
              {t.items.map((it) => (
                <li key={it.id}>
                  <div className="line1">
                    <span className={"tc-lv " + PRI_CLS[it.priority]}>{it.priority}</span>
                    <ExtLink href={nvdUrl(it.id)} className="cve">{it.id}</ExtLink>
                    <b>{it.title}</b>
                  </div>
                  {it.impact && <p className="small">{it.impact}</p>}
                  {it.action && <p className="small act"><b>조치</b>{it.action}</p>}
                </li>
              ))}
            </ul>
          )}
        </section>
      ))}

      {d.kernelPlan && <><h4>커널 업데이트 전략</h4><p className="small">{d.kernelPlan}</p></>}

      {s.kernelSubsystems && s.kernelSubsystems.length > 0 && (
        <details className="tbl">
          <summary>커널 서브시스템별 CVE 수</summary>
          <HBars rows={s.kernelSubsystems} total={s.total} />
        </details>
      )}
      {d.items && d.items.length > 0 && (
        <details className="tbl">
          <summary>AI에 보낸 CVE 목록 ({d.items.length}건)</summary>
          <div className="tw">
            <table>
              <thead><tr><th>CVE</th><th>주제</th><th className="n">CVSS</th><th>벡터</th><th>서브시스템/CWE</th><th className="n">EPSS</th><th>영향 버전</th><th>설명</th></tr></thead>
              <tbody>
                {d.items.map((i) => (
                  <tr key={i.id}>
                    <td><ExtLink href={nvdUrl(i.id)} className="cve">{i.id}</ExtLink>{i.kev ? " 🔴" : ""}</td>
                    <td>{i.topics.map((t) => TOPIC_SHORT[t] || t).join(", ")}</td>
                    <td className="n">{i.score != null ? i.score.toFixed(1) : "·"}</td>
                    <td className="mono small">{i.vector || "·"}</td>
                    <td>{i.sub || i.cwe || "·"}</td>
                    <td className="n">{i.epss != null ? (i.epss * 100).toFixed(1) + "%" : "·"}</td>
                    <td className="small">{(i.ranges || []).join(", ") || "·"}</td>
                    <td className="ai-desc" title={i.desc}>{i.desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      <p className="src">AI(GPT)가 NVD 데이터를 바탕으로 쓴 분석입니다. 입력에 없는 CVE 번호는 서버에서 지웁니다. 고정 커널 버전은 배포판 보안 공지로 최종 확인하세요.</p>
    </div>
  );
}

// AI checklist lines for the page's "오늘 점검할 것", only from today's analyses.
export function aiChecks(doc) {
  if (!doc || !doc.checks || !doc.checks.length) return [];
  const at = new Date(doc.at || doc.generatedAt);
  if (at.toDateString() !== new Date().toDateString()) return [];
  return doc.checks.map((c, i) => ({ id: "ai:" + doc.id + ":" + i, level: 2, ai: true, title: c, detail: "AI 심층 분석 제안 (" + (doc.params.topics || []).map((t) => TOPIC_SHORT[t] || t).join("·") + ")" }));
}
