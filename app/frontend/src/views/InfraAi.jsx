import { useEffect, useState } from "react";
import { fmt } from "../lib/util.js";
import { ExtLink } from "../components/common.jsx";
import { HBars } from "../components/Charts.jsx";
import { Icon } from "../components/Icon.jsx";

// AI 심층 분석: the worker searches NVD for Ceph·kernel·virtualization·network CVEs and has GPT analyse them at the
// AI briefing's scheduled times (SUMMARY_CRON). This card only reads the results (GET api/infra/ai).
// onDoc hands the shown result's checklist to the page's "오늘 점검할 것".
const nvdUrl = (id) => "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id);
const RISK = { high: ["p0", "위험 높음"], medium: ["p1", "주의"], low: ["p3", "낮음"] };
const PRI_CLS = { P0: "p0", P1: "p1", P2: "p2", P3: "p3" };
const TOPIC_SHORT = { ceph: "Ceph", kernel: "커널", virt: "가상화", network: "네트워크" };

// "0 7,12,19 * * *" -> "07:00·12:00·19:00" (simple daily crons only; anything else is shown as is)
export function cronTimes(cron) {
  const m = /^(\d+(?:,\d+)*)\s+(\d+(?:,\d+)*)\s+\*\s+\*\s+\*$/.exec((cron || "").trim());
  if (!m) return cron || "";
  const mins = m[1].split(","), hrs = m[2].split(",");
  return hrs.flatMap((h) => mins.map((mi) => h.padStart(2, "0") + ":" + mi.padStart(2, "0"))).join("·");
}

export default function InfraAi({ onDoc }) {
  const [meta, setMeta] = useState(null);       // GET response without doc
  const [doc, setDoc] = useState(null);
  const [err, setErr] = useState("");

  const load = (id) => fetch("api/infra/ai" + (id ? "?id=" + id : ""), { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status))))
    .then(({ doc: d, ...m }) => { setMeta(m); setDoc(d); onDoc && onDoc(d); setErr(""); })
    .catch((e) => setErr("AI 분석 결과를 불러오지 못했습니다: " + e.message));
  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="card wide ai-infra">
      <div className="tc-head">
        <h3><Icon name="spark" /> AI 심층 분석 · Ceph·리눅스 커널·가상화·네트워크</h3>
        {meta && meta.history.length > 0 && (
          <select aria-label="지난 분석" value={doc ? doc.id : ""} onChange={(e) => load(e.target.value)}>
            {meta.history.map((h) => (
              <option key={h.id} value={h.id}>
                {new Date(h.at).toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                {" · " + h.params.days + "일" + (h.slot ? "" : " · 수동")}
              </option>
            ))}
          </select>
        )}
      </div>
      <p className="why">
        {meta ? "매일 " + cronTimes(meta.schedule) + "(AI 요약과 같은 시각)" : "AI 요약과 같은 시각"}에 서버가 NVD에서 최근 {meta ? meta.days : 7}일 공개된
        Ceph·커널·가상화·네트워크 CVE를 받아, 커널 CVE는 서브시스템(net·netfilter·KVM·virtio·ceph 등)으로 분류하고 EPSS를 붙여 GPT에 분석을 맡깁니다.
      </p>
      {meta && !meta.enabled && <p className="small muted">서버에 OPENAI_API_KEY가 없거나 INFRA_AI_ENABLED=false라 자동 분석이 꺼져 있습니다. 지난 결과만 볼 수 있습니다.</p>}
      {err && <p className="ai-err">{err}</p>}
      {meta && !doc && !err && <p className="muted small">아직 분석 결과가 없습니다. 다음 예약 시각에 자동으로 생깁니다(지금 바로: <code>docker compose exec worker python -m radar infra-ai</code>).</p>}
      {doc && <Result d={doc} />}
    </div>
  );
}

function Result({ d }) {
  const s = d.stats || {};
  const errs = Object.keys(d.nvdErrors || {});
  return (
    <div className="ai-res">
      <p className="ai-run-meta small muted">
        {new Date(d.at || d.generatedAt).toLocaleString("ko-KR")} · {s.from} ~ {s.to} · NVD CVE {fmt(s.total || 0)}건 중 {fmt(s.sent || 0)}건 분석
        {" · 실제 악용 " + (s.kev || 0) + " · 원격·무인증 " + (s.remoteNoAuth || 0) + " · 점수 없음 " + (s.unscored || 0)}
        {" · " + d.model}{d.elapsedSec ? " · " + Math.round(d.elapsedSec) + "초" : ""}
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
