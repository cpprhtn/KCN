// Five top-level menu groups; each group holds one or more views shown as sub-tabs.
// Developer mode reorders the 제품·패키지 group so packages and the dependency checker come first.
export const GROUPS = [
  { key: "brief", icon: "today", label: "오늘", views: [["brief", "오늘"]] },
  { key: "urgent", icon: "flame", label: "긴급 취약점", views: [["kev", "실제 악용"], ["critical", "고위험 신규"]] },
  { key: "notice", icon: "flag", label: "국내·해외 공지", views: [["domestic", "국내 공지"], ["intel", "해외 소식"]] },
  { key: "product", icon: "box", label: "제품·패키지", views: [["upd", "제품 업데이트"], ["pkg", "패키지"], ["scan", "내 프로젝트 검사"]],
    dev: [["pkg", "패키지"], ["scan", "내 프로젝트 검사"], ["upd", "제품 업데이트"]] },
  { key: "ref", icon: "book", label: "분석·자료", views: [["insights", "인사이트"], ["ai", "AI 요약 기록"], ["routine", "대응 루틴"], ["sources", "정보원"]] },
];

export const viewsOf = (g, mode) => (mode === "dev" && g.dev ? g.dev : g.views);
export const groupOf = (view) => GROUPS.find((g) => g.views.some(([v]) => v === view)) || null;
