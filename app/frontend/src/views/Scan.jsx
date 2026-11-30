import { useMemo, useRef, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { FORMATS, parseDeps } from "../lib/deps.js";
import { scanDeps } from "../lib/scan.js";
import { addPkgs } from "../lib/stack.js";
import { fmt, koOf } from "../lib/util.js";
import { Badge, CveLink, ExtLink, PageHead } from "../components/common.jsx";
import { CmdCopy, pkgCmds } from "./Packages.jsx";

const SAMPLE = '{\n  "dependencies": {\n    "next": "15.1.0",\n    "react": "^19.0.0"\n  }\n}';

export default function Scan() {
  const { data, ready, loadMsg, setStack } = useApp();
  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const [drag, setDrag] = useState(false);
  const [added, setAdded] = useState("");
  const [err, setErr] = useState("");
  const file = useRef(null);

  const parsed = useMemo(() => (text.trim() ? parseDeps(text, name) : null), [text, name]);
  const res = useMemo(() => (parsed && parsed.deps.length && ready ? scanDeps(parsed.deps, data.pkg) : null), [parsed, ready, data.pkg]);

  const readFile = (f) => {
    if (!f) return;
    setErr("");
    if (f.size > 8e6) { setName(""); setText(""); setErr(f.name + "은(는) 8MB가 넘어 읽지 않았습니다. 큰 lockfile이라면 osv-scanner로 검사하세요."); return; }
    f.text().then((t) => { setName(f.name); setText(t); setAdded(""); }, () => setErr(f.name + "을(를) 읽지 못했습니다."));
  };
  const onDrop = (e) => { e.preventDefault(); setDrag(false); readFile(e.dataTransfer.files[0]); };

  return (
    <section>
      <PageHead title="내 프로젝트 검사">의존성 파일을 붙여넣거나 끌어다 놓으면, 최근 공개된 고위험 취약점과 악성 패키지에 해당하는 것이 있는지 바로 알려 줍니다. 파일은 이 브라우저 안에서만 읽고 어디로도 보내지 않습니다.</PageHead>

      <div className={"panel drop" + (drag ? " on" : "")} onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}>
        <div className="drop-h">
          <b>지원 형식</b>
          <span className="muted small">{Object.values(FORMATS).join(" · ")}. 정확한 결과를 보려면 package-lock.json처럼 실제 설치 버전이 적힌 파일이 좋습니다.</span>
        </div>
        <textarea className="deps" spellCheck="false" aria-label="의존성 파일 내용" placeholder={"여기에 파일 내용을 붙여넣거나, 파일을 끌어다 놓으세요.\n\n예)\n" + SAMPLE}
          value={text} onChange={(e) => { setText(e.target.value); setName(""); setAdded(""); setErr(""); }} />
        <div className="addrow">
          <button className="btn ghost sm" type="button" onClick={() => file.current.click()}>파일 고르기</button>
          <input ref={file} type="file" hidden accept=".json,.txt,.toml,.mod,.in,.yaml,.yml,.lock" onChange={(e) => readFile(e.target.files[0])} />
          {text && <button className="btn ghost sm" type="button" onClick={() => { setText(""); setName(""); }}>지우기</button>}
          {parsed && <span className="muted small">{(name ? name + " · " : "") + (parsed.fmt ? FORMATS[parsed.fmt] + " 형식, 패키지 " + fmt(parsed.deps.length) + "개" : "")}</span>}
        </div>
        {parsed && parsed.error && <p className="warn small">{parsed.error}. 위 형식 중 하나인지 확인하세요.</p>}
        {err && <p className="warn small">{err}</p>}
      </div>

      {!ready && text && <p className="empty">{loadMsg}</p>}
      {res && <Results res={res} deps={parsed.deps} added={added} days={[data.pkg.ghsaDays || 30, data.pkg.malDays || 14]}
        onAdd={(which) => {
          // problems only by default; a whole lockfile would flood the stack with transitive packages
          const hit = new Set([...res.mal, ...res.vuln, ...res.check].map((r) => r.dep.e + ":" + r.dep.n));
          const pick = which === "all" ? parsed.deps.filter((d) => !d.dev) : parsed.deps.filter((d) => hit.has(d.e + ":" + d.n));
          setStack((s) => addPkgs(s, pick)); setAdded(which);
        }} />}

      <p className="muted small">
        기준 데이터: GitHub 검수 보안 권고(High·Critical) 최근 {data.pkg.ghsaDays || 30}일, OpenSSF 악성 패키지 최근 {data.pkg.malDays || 14}일.
        그 이전에 공개된 취약점까지 전부 확인하려면 <ExtLink href="https://google.github.io/osv-scanner/">osv-scanner ↗</ExtLink>나 <code>npm audit</code>·<code>pip-audit</code>를 함께 쓰세요.
      </p>
    </section>
  );
}

function Results({ res, deps, added, onAdd, days }) {
  const total = res.mal.length + res.vuln.length + res.check.length;
  const nDirect = deps.filter((d) => !d.dev).length;
  return (
    <div className="scan-res">
      <div className={"scan-sum " + (res.mal.length || res.vuln.length ? "bad" : res.check.length ? "warn" : "none")}>
        <b>{res.mal.length ? "악성 패키지가 들어 있습니다" : res.vuln.length ? "업데이트가 필요한 패키지가 있습니다" : res.check.length ? "버전을 확인해야 할 패키지가 있습니다"
          : "최근 " + days[0] + "일 고위험 권고·" + days[1] + "일 악성 패키지 중에는 해당하는 것이 없습니다"}</b>
        <span>{"패키지 " + fmt(deps.length) + "개 중 KCN 데이터에 이름이 있는 것 " + res.covered + "개 → 악성 " + res.mal.length + " · 취약 " + res.vuln.length + " · 확인 필요 " + res.check.length}</span>
        {!total && <span className="small">그 이전에 공개된 취약점은 이 검사에 들어 있지 않습니다. 안전하다는 뜻이 아니니 npm audit·pip-audit·osv-scanner로 한 번 더 확인하세요.</span>}
        <span className="scan-add">
          {total > 0 && <button className="btn ghost sm" type="button" onClick={() => onAdd("hits")} disabled={!!added}>{added === "hits" ? "내 스택에 추가함" : "문제 있는 패키지를 내 스택에 추가"}</button>}
          <button className="btn ghost sm" type="button" onClick={() => onAdd("all")} disabled={!!added}>{added === "all" ? "내 스택에 추가함" : "전체 " + fmt(nDirect) + "개 추가(개발용 제외)"}</button>
        </span>
      </div>
      {total > 0 && (
        <ul className="list">
          {res.mal.map((r) => <MalRow key={"m" + r.it.id} r={r} />)}
          {res.vuln.map((r) => <AdvRow key={"v" + r.it.id + r.p.n} r={r} />)}
          {res.check.map((r) => <AdvRow key={"c" + r.it.id + r.p.n} r={r} check />)}
        </ul>
      )}
    </div>
  );
}

function MalRow({ r }) {
  return (
    <li className="item">
      <div className="score kev"><b>MAL</b><span>{r.dep.e}</span></div>
      <div className="body">
        <div className="line1"><span className="prod">{r.dep.n}</span>{r.dep.v && <span className="mono small">{r.dep.v}</span>}</div>
        <p className="desc">이 이름의 패키지가 악성코드로 등록돼 있습니다{r.exactHit ? " (설치한 버전이 악성 버전 목록에 있음)" : ""}. 지우고, 이 패키지를 설치한 PC·서버에 있던 키·토큰·비밀번호를 다른 기기에서 교체하세요.</p>
        <div className="badges"><Badge cls="exploit">악성코드 포함</Badge>{r.dep.dev && <Badge cls="info">개발용 의존성</Badge>}</div>
        <div className="foot"><ExtLink href={"https://osv.dev/vulnerability/" + encodeURIComponent(r.it.id)}>{r.it.id} ↗</ExtLink></div>
      </div>
    </li>
  );
}

function AdvRow({ r, check }) {
  const { data } = useApp();
  const { it, p, dep, fix } = r;
  const cmds = fix ? pkgCmds({ ...p, fix: [fix] }, 1) : [];
  return (
    <li className="item">
      <div className={"score " + (it.kev ? "kev" : check ? "info" : "crit")}><b>{it.kev ? "악용" : it.sev === "C" ? "CRIT" : "HIGH"}</b><span>{check ? "확인" : "취약"}</span></div>
      <div className="body">
        <div className="line1">
          <span className="prod">{dep.n}</span>
          <span className="mono small">{dep.v ? (dep.exact ? dep.v : (dep.spec || dep.v) + " (범위 표기)") : "버전 모름"}</span>
          <ExtLink href={"https://github.com/advisories/" + encodeURIComponent(it.id)} className="cve">{it.id}</ExtLink>
        </div>
        {(koOf(data, it.id) || it.s) && <p className={"desc" + (koOf(data, it.id) ? "" : " ko-en")}>{koOf(data, it.id) || it.s}</p>}
        <div className="badges">
          {it.kev && <Badge cls="exploit">실제 악용 (KEV)</Badge>}
          {check && <Badge cls="info">{dep.v ? "이 범위 안에 취약한 버전이 있습니다. 실제 설치 버전을 확인하세요" : "설치 버전을 확인하세요"}</Badge>}
          {fix ? <Badge cls="plain mono">{fix} 이상으로</Badge> : <Badge cls="plain">수정 버전 미공개</Badge>}
          {dep.dev && <Badge cls="info">개발용 의존성</Badge>}
        </div>
        {cmds.length > 0 && <div className="act cmdrow">{cmds.map((k) => <CmdCopy key={k.cmd} cmd={k.cmd} />)}<span className="muted small">하위 의존성이면 직접 설치 대신 상위 패키지를 올리거나 package.json의 overrides로 버전을 고정하세요.</span></div>}
        {it.cve && <div className="foot"><CveLink id={it.cve} /></div>}
      </div>
    </li>
  );
}
