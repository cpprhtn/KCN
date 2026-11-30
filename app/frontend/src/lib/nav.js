// Left menu: the screens people open every day sit at the top level; sub-tabs only split one kind of data.
// Both modes show the same items under the same names and URLs; only the order changes.
export const GROUPS = [
  { key: "brief", icon: "today", label: "오늘", views: [["brief", "오늘"]] },
  { key: "kev", icon: "flame", label: "실제 악용", views: [["kev", "실제 악용"]] },
  { key: "critical", icon: "shield", label: "고위험 신규", views: [["critical", "고위험 신규"]] },
  { key: "domestic", icon: "flag", label: "국내 공지", views: [["domestic", "국내 공지"]] },
  { key: "intel", icon: "globe", label: "해외 권고", views: [["intel", "공식 권고"], ["news", "연구·뉴스"]] },
  { key: "upd", icon: "update", label: "제품 업데이트", views: [["upd", "제품 업데이트"]] },
  { key: "scan", icon: "search", label: "내 프로젝트 검사", views: [["scan", "내 프로젝트 검사"]] },
  { key: "pkg", icon: "box", label: "패키지 보안", views: [["pkg", "취약점"], ["mal", "악성 패키지"]] },
  { key: "ref", icon: "book", label: "리포트·자료", views: [["insights", "인사이트"], ["ai", "AI 요약 기록"], ["routine", "대응 루틴"], ["sources", "정보원"]] },
];

const ORDER = {
  sec: ["brief", "kev", "critical", "domestic", "intel", "upd", "scan", "pkg", "ref"],
  dev: ["brief", "scan", "pkg", "critical", "kev", "intel", "upd", "domestic", "ref"],
};
const BY_KEY = Object.fromEntries(GROUPS.map((g) => [g.key, g]));

export const groupsFor = (mode) => (ORDER[mode] || ORDER.sec).map((k) => BY_KEY[k]);
export const viewsOf = (g) => g.views;
export const groupOf = (view) => GROUPS.find((g) => g.views.some(([v]) => v === view)) || null;
// phones show this many items in the bar; the rest open from "전체 메뉴"
export const MOBILE_FIRST = 4;
