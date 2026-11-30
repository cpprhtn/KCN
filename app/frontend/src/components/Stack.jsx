import { useMemo, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { addTerms, PRESETS, stackHits, stackSize } from "../lib/stack.js";
import { Badge } from "./common.jsx";

// Chip editor for "내 스택" (products, vendors, packages). Saved in this browser only.
export function StackBar({ mode = "sec", compact = false }) {
  const { stack, setStack } = useApp();
  const [t, setT] = useState("");
  const add = (e) => {
    e.preventDefault();
    const list = t.split(/[,\n]/);
    setStack((s) => addTerms(s, list)); setT("");
  };
  const rmTerm = (x) => setStack((s) => ({ ...s, terms: s.terms.filter((y) => y !== x) }));
  const rmPkg = (x) => setStack((s) => ({ ...s, pkgs: s.pkgs.filter((y) => !(y.e === x.e && y.n === x.n)) }));
  const n = stackSize(stack);
  return (
    <div className="watch panel">
      <div className="watch-h">
        <h2>내 스택</h2>
        <span className="muted small">쓰는 제품·벤더·패키지를 넣으면 해당 항목에 "내 스택" 표시가 붙고, 목록에서 내 것만 골라 볼 수 있습니다. 이 브라우저에만 저장됩니다.</span>
      </div>
      <div className="chips">
        {!n && <span className="muted small">아직 비어 있습니다. 아래에서 추가하거나 프리셋을 고르세요.</span>}
        {stack.terms.map((x) => <span key={"t" + x} className="chip">{x}<button type="button" aria-label={x + " 빼기"} onClick={() => rmTerm(x)}>×</button></span>)}
        {stack.pkgs.slice(0, compact ? 12 : 400).map((x) => (
          <span key={"p" + x.e + x.n} className="chip" title={x.e + (x.v ? " " + x.v : "")}>{x.n}<button type="button" aria-label={x.n + " 빼기"} onClick={() => rmPkg(x)}>×</button></span>
        ))}
        {compact && stack.pkgs.length > 12 && <span className="muted small">패키지 외 {stack.pkgs.length - 12}개</span>}
      </div>
      <form className="addrow" onSubmit={add}>
        <input type="text" placeholder="예: Fortinet, Next.js, 한컴 (쉼표로 여러 개)" aria-label="내 스택에 추가" value={t} onChange={(e) => setT(e.target.value)} />
        <button className="btn sm" type="submit" disabled={!t.trim()}>추가</button>
        {n > 0 && <button className="btn ghost sm" type="button" onClick={() => setStack({ terms: [], pkgs: [] })}>모두 지우기</button>}
      </form>
      <details className="presets">
        <summary>프리셋에서 고르기</summary>
        <div className="chips">
          {[...PRESETS[mode], ...PRESETS[mode === "dev" ? "sec" : "dev"]].map(([label, terms]) => (
            <button key={label} className="fchip" type="button" onClick={() => setStack((s) => addTerms(s, terms))} title={terms.join(", ")}>{label}</button>
          ))}
        </div>
      </details>
    </div>
  );
}

const KIND_LABEL = { kev: "실제 악용", critical: "고위험 신규", upd: "제품 업데이트", ghsa: "패키지 취약점", mal: "악성 패키지", kisa: "KISA", rss: "KNVD" };
const hitTitle = (h) => {
  const it = h.it;
  if (h.kind === "kev" || h.kind === "critical") return it.id + " " + [it.vendor, it.product].filter((x) => x && x !== "n/a").join(" · ");
  if (h.kind === "upd") return it.vendor + " 보안 업데이트 (CVE " + (it.count || it.cves.length) + "건)";
  if (h.kind === "ghsa") return it.id + " " + (it.p || []).map((p) => p.n).join(", ");
  if (h.kind === "mal") return it.n + " (" + it.e + ")";
  return it.title;
};

// "오늘" card: what in the recent data touches my stack. Without a stack it offers to set one up.
export function MineCard({ mode = "sec" }) {
  const { data, ready, stack, mine, done, setView, setStackOnly } = useApp();
  const hits = useMemo(() => (ready && stackSize(stack) ? stackHits(data, mine, done) : []), [data, ready, stack, mine, done]);
  const [edit, setEdit] = useState(false);
  if (!ready) return null;
  const n = stackSize(stack);
  return (
    <div className="panel mine-card">
      <div className="brief-top">
        <h2>내 스택 해당</h2>
        <span className="muted small">{n ? "최근 2~4주 사이 내 스택(" + n + "개)에 해당하는 항목" + (hits.length ? " " + hits.length + "건" : "이 없습니다") : "쓰는 제품이나 패키지를 등록하면 여기서 바로 모아 봅니다."}</span>
        <button className="btn ghost sm" type="button" onClick={() => setEdit(!edit)} aria-expanded={edit}>{edit ? "닫기" : n ? "내 스택 편집" : "내 스택 만들기"}</button>
      </div>
      {edit && <StackBar mode={mode} compact />}
      {hits.length > 0 && (
        <ul>
          {hits.slice(0, 8).map((h) => (
            <li key={h.kind + h.key}>
              <Badge cls={h.rank >= 8 ? "exploit" : "info"}>{KIND_LABEL[h.kind]}</Badge>
              <a href={"#" + h.view} onClick={(e) => { e.preventDefault(); setStackOnly(true); setView(h.view); }}>{hitTitle(h)}</a>
              <span className="muted small">{h.date}</span>
            </li>
          ))}
          {hits.length > 8 && <li className="muted small">그 외 {hits.length - 8}건은 각 목록에서 "내 스택만"을 켜고 보세요.</li>}
        </ul>
      )}
    </div>
  );
}

export function MineBadge({ it, kind }) {
  const { mine } = useApp();
  const m = mine(it, kind);
  return m ? <Badge cls="mine">내 스택 · {m}</Badge> : null;
}

// "내 스택만" toggle for list headers; hidden until the stack has something in it.
export function StackToggle() {
  const { stack, stackOnly, setStackOnly } = useApp();
  if (!stackSize(stack)) return null;
  return (
    <label className="tog">
      <input type="checkbox" checked={stackOnly} onChange={(e) => setStackOnly(e.target.checked)} />
      내 스택만
    </label>
  );
}
