import { daysAgo, enName, fixText, groupFix, groupText, hasSig, isRce, koOf, riskScore, uniq } from "./util.js";
import { domesticItems, urgentDomestic } from "./domestic.js";
import { HIT_KIND, hitLabel } from "./stack.js";
import { summaryText } from "./report.js";

const MAX_SHOWN = 4;

// Today's call: new KEV in 7 days first, then urgent domestic notices (KISA·KNVD) and remote/no-auth Critical
// with an exploit signal in 14 days.
// Returns { head, cls, sub, shown:[row], more:[row], all:[row] } where row = { pill, pillText, it, kind, why }.
// kind "kisa" rows carry a merged domestic notice (lib/domestic.js) as it. why: the one-line reason it is here.
export function computeVerdict(data, done) {
  const from7 = daysAgo(7), from14 = daysAgo(14);
  const k7 = data.kev.filter((v) => v.added >= from7 && !done[v.id]).sort((a, b) => riskScore(b, "kev") - riskScore(a, "kev"));
  const k7ids = new Set(k7.map((x) => x.id));
  const hot = data.critical
    .filter((c) => c.published >= from14 && isRce(c) && hasSig(c) && !c.kev && !done[c.id] && !k7ids.has(c.id))
    .sort((a, b) => riskScore(b, "critical") - riskScore(a, "critical"));
  const edgeN = k7.filter((v) => v.edge).length;
  const dom = urgentDomestic(data, done, from7);
  const domX = dom.filter((d) => d.exploit), domW = dom.filter((d) => !d.exploit);

  if (!k7.length && !hot.length && !dom.length) {
    return { head: "지난 7일 새로 확인된 실제 악용이 없습니다", cls: "ok", sub: "고위험 신규 목록은 왼쪽 메뉴에서 볼 수 있습니다.", shown: [], more: [], all: [] };
  }
  const head = k7.length ? "지난 7일 실제 악용 " + k7.length + "건이 새로 확인됐습니다"
    : hot.length ? "즉시 위험한 고위험 취약점 " + hot.length + "건" : "국내 긴급 공지 " + dom.length + "건";
  const sub = [
    k7.length && edgeN ? "그중 VPN·방화벽 같은 경계 장비 " + edgeN + "건" : "",
    hot.length && k7.length ? "최근 2주 고위험 중 인증 없이 원격 + 공격 코드 공개 " + hot.length + "건" : "",
    dom.length && (k7.length || hot.length) ? "국내 긴급 공지 " + dom.length + "건" : "",
    "처리했으면 각 항목의 ‘확인함’을 누르세요",
  ].filter(Boolean).join(" · ");
  const all = [
    ...k7.slice(0, 20).map((it) => ({ pill: "p1", pillText: "실제 악용", it, kind: "kev", why: whyKev(it) })),
    ...domX.slice(0, 4).map((d) => ({ pill: "p1", pillText: "국내 긴급", it: d.n, kind: "kisa", why: d.why })),
    ...hot.slice(0, 8).map((it) => ({ pill: "p2", pillText: "즉시 위험", it, kind: "critical", why: whyHot(it) })),
    ...domW.slice(0, 4).map((d) => ({ pill: "p2", pillText: "국내 주의", it: d.n, kind: "kisa", why: d.why })),
  ];
  // a busy KEV day must not push the first domestic notice behind "더 보기"
  const firstDom = all.findIndex((r) => r.kind === "kisa");
  if (firstDom >= MAX_SHOWN) all.splice(MAX_SHOWN - 1, 0, all.splice(firstDom, 1)[0]);
  return { head, cls: k7.length || domX.length ? "p1" : "p2", sub, shown: all.slice(0, MAX_SHOWN), more: all.slice(MAX_SHOWN), all };
}

const pctTxt = (x) => (x * 100 >= 10 ? (x * 100).toFixed(0) : (x * 100).toFixed(1)) + "%";
const epssTxt = (it) => (it.epss != null && it.epss >= 0.01 ? "EPSS " + pctTxt(it.epss) : "");

function whyKev(it) {
  return ["CISA KEV 등재 " + it.added, it.ransomware === "Known" ? "랜섬웨어에 쓰임" : "", it.edge ? "경계 장비" : "", epssTxt(it)].filter(Boolean).join(" · ");
}
function whyHot(it) {
  const sig = it.exploitation === "active" ? "SSVC 실제 악용" : "공격 코드(PoC) 공개";
  return ["인증 없이 원격", sig, "CVSS " + Number(it.score).toFixed(1), epssTxt(it)].filter(Boolean).join(" · ");
}

// verdict should be computed without the done filter so a reviewed day still reports everything;
// extra: { summary, mode, hits, done } — items in done get "(확인함)", the AI briefing and stack hits are added.
export function reportText(data, verdict, extra = {}) {
  if (!data.meta) return "";
  const L = [], gen = new Date(data.meta.generatedAt).toLocaleDateString("ko-KR");
  L.push("[KCN] " + gen + " 기준", "", "■ 오늘 판정: " + verdict.head);
  const done = extra.done || {};
  const mark = (keys) => (keys.some((k) => done[k]) ? " (확인함)" : "");
  verdict.all.forEach(({ pillText, it, kind, why }) => {
    const tail = (why ? " — 근거: " + why : "");
    if (kind === "kisa") { L.push("- [" + pillText + "] 국내 공지 " + it.date + " " + it.title + mark(it.keys) + " " + it.link + tail); return; }
    if (kind === "update") {
      const gf = groupFix(it);
      L.push("- [" + pillText + "] " + it.vendor + " 보안 업데이트 (" + it.date + "): " + groupText(data, it).t + (gf ? " (버전: " + gf + ")" : "") + ((it.refs || [])[0] ? " " + it.refs[0] : ""));
      return;
    }
    let line = "- [" + pillText + "] " + it.id + mark([it.id]) + " " + [it.vendor, it.product].filter(Boolean).join(" ") + ": " + (koOf(data, it.id) || enName(it));
    const ft = fixText(it.fix); if (ft) line += " (버전: " + ft + ")";
    L.push(line + tail);
  });
  const from7 = daysAgo(7), k7 = data.kev.filter((v) => v.added >= from7);
  const crit14 = data.critical.filter((c) => c.published >= daysAgo(14));
  const hot = crit14.filter((c) => isRce(c) && hasSig(c)).length;
  const dom7 = domesticItems(data).filter((n) => n.date >= from7);
  L.push("", "■ 최근 7일");
  L.push("- 실제 악용(KEV) 신규 " + k7.length + "건: 경계 장비 " + k7.filter((v) => v.edge).length + "건, 랜섬웨어 연관 " + k7.filter((v) => v.ransomware === "Known").length + "건, 침해 흔적 점검 필요 " + k7.filter((v) => v.forensic).length + "건");
  L.push("- 신규 CVSS 9.0+ (14일) " + crit14.length + "건 중 원격·무인증·무조작 + 악용 신호 " + hot + "건");
  if (dom7.length) L.push("- 국내 공지(KISA·KNVD) " + dom7.length + "건: " + uniq(dom7.map((k) => k.vendor || k.title)).slice(0, 12).join(", "));
  if (extra.hits && extra.hits.length) {
    L.push("", "■ 내 스택 해당 " + extra.hits.length + "건");
    extra.hits.slice(0, 10).forEach((h) => L.push("- " + h.date + " [" + HIT_KIND[h.kind] + "] " + hitLabel(h) + " (" + h.m + ")"));
    if (extra.hits.length > 10) L.push("- 그 외 " + (extra.hits.length - 10) + "건");
  }
  const ai = summaryText(extra.summary, extra.mode);
  if (ai) L.push("", ai);
  L.push("", "출처: CISA KEV, CVE List V5, KISA 보호나라·KNVD" + (ai ? ", AI 요약(ChatGPT)" : "") + " · " + location.origin + location.pathname);
  return L.join("\n");
}
