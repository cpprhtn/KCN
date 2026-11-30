import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useApp } from "./lib/AppContext.jsx";
import { GROUPS, groupOf, viewsOf } from "./lib/nav.js";
import { CVE_ID } from "./lib/search.js";
import { domesticItems } from "./lib/domestic.js";
import { daysAgo, LS } from "./lib/util.js";
import { Icon } from "./components/Icon.jsx";
import Brief from "./views/Brief.jsx";
import AiHistory from "./views/AiHistory.jsx";
import ListView from "./views/ListView.jsx";
import { Intel } from "./views/Knvd.jsx";
import Domestic from "./views/Domestic.jsx";
import Updates from "./views/Updates.jsx";
import Packages from "./views/Packages.jsx";
import Insights from "./views/Insights.jsx";
import Sources from "./views/Sources.jsx";
import Routine from "./views/Routine.jsx";
import Scan from "./views/Scan.jsx";
import Search from "./views/Search.jsx";
import CveDetail from "./views/CveDetail.jsx";

export default function App() {
  return (
    <div className="app">
      <TopBar />
      <Sidebar />
      <Main />
    </div>
  );
}

// ---------- top bar
function TopBar() {
  const { setView, setQuery } = useApp();
  const [q, setQ] = useState("");

  // An exact CVE id opens its page; anything else searches every loaded dataset.
  const onSearch = (e) => {
    e.preventDefault();
    const s = q.trim(); if (!s) return;
    if (CVE_ID.test(s)) setView("cve", true, s.toUpperCase());
    else { setQuery(s); setView("search", true, s); }
    document.getElementById("main")?.scrollIntoView({ block: "start" });
  };

  return (
    <header className="topbar">
      <a className="logo" href="#brief" aria-label="KCN 홈"><Icon name="logo" /><span>KCN</span></a>
      <Fresh />
      <form className="search" role="search" onSubmit={onSearch}>
        <Icon name="search" />
        <input type="search" placeholder="CVE 번호, 제품, 패키지 이름으로 전체 찾기" aria-label="전체 검색" autoComplete="off" value={q} onChange={(e) => setQ(e.target.value)} />
      </form>
      <div className="top-actions"><ModeSwitch /><ThemeButton /></div>
    </header>
  );
}

function Fresh() {
  const { data, ready } = useApp();
  if (!ready) return <span className="fresh" aria-live="polite"><span className="dot" aria-hidden="true" /><span>불러오는 중…</span></span>;
  const t = new Date(data.meta.generatedAt), hrs = (Date.now() - t.getTime()) / 36e5;
  const s = t.toLocaleString("ko-KR", { month: "long", day: "numeric", hour: "numeric", minute: "2-digit" });
  return (
    <span className={"fresh" + (hrs > 36 ? " stale" : "")} aria-live="polite">
      <span className="dot" aria-hidden="true" />
      <span>{s + " 기준" + (hrs > 36 ? " · 갱신이 " + Math.floor(hrs / 24) + "일째 멈춰 있습니다" : "")}</span>
    </span>
  );
}

// 보안 운영 / 개발자: changes what "오늘" leads with, the menu order and how terms are worded.
function ModeSwitch() {
  const { mode, setMode } = useApp();
  return (
    <div className="seg mode" role="group" aria-label="보기 방식">
      <button type="button" aria-pressed={mode === "sec"} onClick={() => setMode("sec")} title="KEV·경계 장비·국내 공지 중심">보안 운영</button>
      <button type="button" aria-pressed={mode === "dev"} onClick={() => setMode("dev")} title="패키지·프레임워크·내 프로젝트 중심, 쉬운 말">개발자</button>
    </div>
  );
}

function ThemeButton() {
  const root = document.documentElement;
  const cur = () => root.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const [theme, setTheme] = useState(cur);
  const flip = () => {
    const t = cur() === "dark" ? "light" : "dark";
    root.dataset.theme = t; LS.set("kcn.theme", t); setTheme(t);
  };
  return (
    <button className="icon-btn" type="button" aria-label="밝은 화면/어두운 화면 전환" onClick={flip}>
      <Icon name={theme === "dark" ? "sun" : "moon"} />
    </button>
  );
}

// ---------- sidebar
function counts(data) {
  if (!data.meta) return {};
  const d7 = daysAgo(7), d14 = daysAgo(14), d30 = daysAgo(30);
  const grp = Object.fromEntries((data.rss.feeds || []).map((f) => [f.name, f.group || "knvd"]));
  return {
    kev: data.kev.length,
    critical: data.critical.filter((c) => c.published >= d14).length,
    upd: data.updates.filter((g) => g.date >= d30).length,
    pkg: data.pkg.ghsa.length || "",
    domestic: domesticItems(data).filter((n) => n.date >= d30).length || "",
    intel: data.rss.items.filter((r) => r.date >= d7 && grp[r.feed] === "intel").length || "",
  };
}

function Sidebar() {
  const { data, view, setView, mode } = useApp();
  const nav = useRef(null);
  const [fade, setFade] = useState(false);
  const cur = groupOf(view);
  const tabKey = cur ? cur.key : "";
  const c = counts(data);

  // Phones: the tab row scrolls sideways; fade the edge and keep the selected tab in view.
  useLayoutEffect(() => {
    const t = nav.current; if (!t) return;
    const sel = t.querySelector('[aria-selected="true"]');
    if (sel && t.scrollWidth > t.clientWidth) {
      const l = sel.offsetLeft - 16, r = sel.offsetLeft + sel.offsetWidth + 16;
      if (l < t.scrollLeft) t.scrollLeft = l; else if (r > t.scrollLeft + t.clientWidth) t.scrollLeft = r - t.clientWidth;
    }
    setFade(t.scrollWidth - t.clientWidth - t.scrollLeft > 6);
  }, [tabKey]);
  useEffect(() => {
    const t = nav.current;
    const on = () => setFade(t.scrollWidth - t.clientWidth - t.scrollLeft > 6);
    t.addEventListener("scroll", on, { passive: true }); window.addEventListener("resize", on);
    return () => { t.removeEventListener("scroll", on); window.removeEventListener("resize", on); };
  }, []);

  const m = data.meta;
  const kisaWarn = m && !(m.kisaStatus === "ok" || m.kisaStatus === "skipped")
    ? "KISA 공지를 이번에 가져오지 못했습니다" + (m.kisaFetchedAt ? " (마지막 성공 " + new Date(m.kisaFetchedAt).toLocaleDateString("ko-KR", { month: "long", day: "numeric" }) + ")" : "")
    : "";

  return (
    <aside className="sidebar">
      <nav ref={nav} className={"tabs side-nav" + (fade ? " tfade" : "")} role="tablist" aria-label="보기">
        {GROUPS.map((g) => {
          const first = viewsOf(g, mode)[0][0];
          return (
            <button key={g.key} className="tab" role="tab" type="button" aria-selected={tabKey === g.key} onClick={() => setView(first)}>
              <Icon name={g.icon} /><span className="lbl">{g.label}</span>{c[first] !== undefined && c[first] !== "" && <span className="cnt">{c[first]}</span>}
            </button>
          );
        })}
      </nav>
      <details className="side-group gloss">
        <summary>용어가 낯설다면</summary>
        <dl>
          <div className="legend"><dt>색이 뜻하는 것</dt><dd><span className="b kev">빨강</span> 실제 악용·악성 패키지 · <span className="b poc">주황</span> 공격 코드(PoC) 공개 · <span className="b crit-n">진한 회색</span> 점수만 높음 · <span className="b info">회색</span> 참고 정보·번역 상태</dd></div>
          <div><dt>실제 악용 (KEV)</dt><dd>미국 CISA가 "실제 공격에 쓰였다"고 확인한 취약점 목록. 점수와 상관없이 가장 먼저 처리합니다.</dd></div>
          <div><dt>CVSS 점수</dt><dd>0~10점 심각도. 9.0 이상이 Critical. 점수가 높아도 실제 공격이 없을 수 있고, 반대도 있습니다.</dd></div>
          <div><dt>PoC 공개</dt><dd>공격 방법을 보여 주는 코드가 공개됨. 곧 실제 공격으로 이어지기 쉽습니다.</dd></div>
          <div><dt>인증 없이 원격</dt><dd>로그인 없이 네트워크 너머에서 공격할 수 있음. 외부에 열린 서비스라면 특히 급합니다.</dd></div>
          <div><dt>경계 장비</dt><dd>VPN·방화벽·공유기처럼 인터넷과 내부망 사이에 있는 장비. 공개 직후 대량 스캔이 시작됩니다.</dd></div>
          <div><dt>KNVD</dt><dd>KISA 보안취약점 정보포털. 국내 제품 취약점과 보안공지를 한국어로 냅니다.</dd></div>
          <div><dt>PSIRT</dt><dd>제조사의 제품 보안 대응팀. Cisco·Fortinet 같은 벤더가 자기 제품 취약점과 패치를 직접 공지하는 곳입니다.</dd></div>
          <div><dt>EPSS</dt><dd>FIRST가 매일 계산하는 "30일 안에 실제 공격에 쓰일 확률". AI 요약이 우선순위를 정할 때 참고합니다.</dd></div>
          <div><dt>확인함</dt><dd>처리했거나 해당 없음을 확인한 항목. 오늘의 판정에서 빠집니다(이 브라우저에만 저장).</dd></div>
        </dl>
      </details>
      {kisaWarn && <p className="fresh-sub">{kisaWarn}</p>}
    </aside>
  );
}

// ---------- main
function SubNav() {
  const { data, view, setView, mode } = useApp();
  const g = groupOf(view);
  if (!g || g.views.length < 2) return null;
  const c = counts(data);
  return (
    <div className="seg refnav" role="group" aria-label={g.label}>
      {viewsOf(g, mode).map(([v, l]) => (
        <button key={v} type="button" aria-pressed={v === view} onClick={() => setView(v)}>
          {l}{c[v] !== undefined && c[v] !== "" && <span className="cnt">{c[v]}</span>}
        </button>
      ))}
    </div>
  );
}

function Main() {
  const { view, param } = useApp();
  return (
    <main className="main" id="main">
      <SubNav />
      {view === "brief" && <Brief />}
      {view === "ai" && <AiHistory />}
      {(view === "kev" || view === "critical") && <ListView key={view} kind={view} />}
      {view === "domestic" && <Domestic key={param} />}
      {view === "intel" && <Intel />}
      {view === "upd" && <Updates />}
      {view === "pkg" && <Packages />}
      {view === "insights" && <Insights />}
      {view === "sources" && <Sources />}
      {view === "routine" && <Routine />}
      {view === "scan" && <Scan />}
      {view === "search" && <Search />}
      {view === "cve" && <CveDetail key={param} />}

      <p className="muted small">서버에서 정해진 일정에 자동 갱신됩니다(CVE·KEV 매일, KNVD RSS 30분마다, 해외 소식 1시간마다, AI 요약 7시·12시·19시). 한국어 설명은 LibreTranslate 기계 번역이라 어색할 수 있으니 원문(영문)과 벤더 공지를 함께 확인하세요. 데이터: CISA KEV(GitHub 공식 미러), CVE List V5(CVEProject/cvelistV5), CISA Vulnrichment(SSVC), KISA KNVD·보호나라, 해외 정부·CERT·제조사 PSIRT·익스플로잇·보안 뉴스 RSS, FIRST EPSS. CVSS는 CNA 점수를 우선하고, 없으면 CISA ADP 점수를 씁니다. "경계 장비"는 벤더·제품명 기반 추정입니다. 조치 판단은 벤더 공지로 최종 확인하세요.</p>
      <footer className="site-foot">
        <span>만들고 관리하는 사람</span>
        <a href="https://github.com/cpprhtn" target="_blank" rel="noopener">GitHub · cpprhtn ↗</a>
      </footer>
    </main>
  );
}
