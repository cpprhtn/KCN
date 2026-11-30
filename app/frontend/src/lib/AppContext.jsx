import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { LS, lsMigrated } from "./util.js";
import { initialListState, PAGE } from "./list.js";
import { EMPTY_STACK, stackMatcher } from "./stack.js";
import { useData } from "./useData.js";

export const VIEWS = ["brief", "ai", "kev", "domestic", "intel", "upd", "pkg", "critical", "insights", "sources", "routine", "scan", "search", "cve"];
// Old tabs merged into 국내 공지: #knvd / #kisa open it with that source picked.
const ALIAS = { knvd: ["domestic", "knvd"], kisa: ["domestic", "kisa"] };
export const REF_VIEWS = ["sources", "routine", "insights"];

const Ctx = createContext(null);
export const useApp = () => useContext(Ctx);

// "#cve/CVE-2026-1234" -> ["cve", "CVE-2026-1234"]
function parseHash() {
  const h = decodeURIComponent(location.hash.slice(1));
  const i = h.indexOf("/");
  const v = i < 0 ? h : h.slice(0, i), p = i < 0 ? "" : h.slice(i + 1);
  if (ALIAS[v]) return ALIAS[v];
  return VIEWS.includes(v) ? [v, p] : ["brief", ""];
}
// Mode: "sec" (보안 운영, default) or "dev" (개발자). ?mode=dev in the URL picks it and is remembered.
function initialMode() {
  try {
    const q = new URLSearchParams(location.search).get("mode");
    if (q === "dev" || q === "sec") { LS.set("kcn.mode", q); return q; }
  } catch { /* old browsers */ }
  return LS.get("kcn.mode", "sec") === "dev" ? "dev" : "sec";
}

const hashOf = (v, p) => "#" + v + (p ? "/" + encodeURIComponent(p) : "");

export function AppProvider({ children }) {
  const { data, loadMsg, summary } = useData();
  const [[view, param], setRoute] = useState(parseHash);
  const [done, setDone] = useState(() => lsMigrated("kcn.done", "radar.done", {}));
  const [stack, setStackState] = useState(() => ({ ...EMPTY_STACK, ...LS.get("kcn.stack", {}) }));
  const [stackOnly, setStackOnly] = useState(false);
  const [mode, setModeState] = useState(initialMode);
  const setMode = useCallback((m) => {
    setModeState(m); LS.set("kcn.mode", m);
    try { // keep a shared link in step with the switch
      const u = new URL(location.href);
      if (m === "dev") u.searchParams.set("mode", "dev"); else u.searchParams.delete("mode");
      history.replaceState(history.state, "", u);
    } catch { /* ignore */ }
  }, []);

  // Per-view filter state lives here so it survives switching tabs.
  const [list, setList] = useState({ ...initialListState, shown: PAGE });
  const [upd, setUpd] = useState({ range: 30, sev: "all", shown: 30 });
  const [kisa, setKisa] = useState({ range: 30 });
  const [pkg, setPkg] = useState({ kind: "adv", sev: "all", eco: "", q: "", shown: PAGE });
  const [query, setQuery] = useState("");

  // push=true adds a history entry so the back button returns to the previous screen.
  const setView = useCallback((v, push = true, p = "") => {
    if (ALIAS[v]) [v, p] = ALIAS[v];
    if (!VIEWS.includes(v)) { v = "brief"; p = ""; }
    setRoute([v, p]);
    setList((s) => ({ ...s, shown: PAGE }));
    const h = hashOf(v, p);
    if (push && location.hash !== h) {
      try { history.pushState(null, "", h); } catch { location.hash = h.slice(1); }
    }
  }, []);

  useEffect(() => {
    const on = () => { const [v, p] = parseHash(); setView(v, false, p); };
    window.addEventListener("hashchange", on);
    window.addEventListener("popstate", on);
    return () => { window.removeEventListener("hashchange", on); window.removeEventListener("popstate", on); };
  }, [setView]);

  const toggleDone = useCallback((id, on) => {
    setDone((d) => {
      const n = { ...d };
      if (on) n[id] = Date.now(); else delete n[id];
      LS.set("kcn.done", n);
      return n;
    });
  }, []);

  const setStack = useCallback((f) => {
    setStackState((s) => {
      const n = typeof f === "function" ? f(s) : f;
      LS.set("kcn.stack", n);
      return n;
    });
  }, []);
  const mine = useMemo(() => stackMatcher(stack), [stack]);

  const value = useMemo(() => ({
    data, loadMsg, summary, ready: !!data.meta,
    view, param, setView, done, toggleDone, mode, setMode,
    stack, setStack, mine, stackOnly, setStackOnly,
    list, setList, upd, setUpd, kisa, setKisa, pkg, setPkg, query, setQuery,
  }), [data, loadMsg, summary, view, param, setView, done, toggleDone, mode, setMode, stack, setStack, mine, stackOnly, list, upd, kisa, pkg, query]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
