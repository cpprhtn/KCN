// Plain-text versions of an AI briefing, for "보고용으로 복사" and the per-briefing copy button.
const LV = { urgent: "지금", watch: "이번 주", info: "참고" };

export function slotText(slot) {
  const h = parseInt((slot || "").slice(0, 2), 10);
  if (isNaN(h)) return "수동 실행";
  return (h < 12 ? "오전 " : h === 12 ? "낮 " : h < 18 ? "오후 " : "저녁 ") + (h > 12 ? h - 12 : h) + "시";
}

// mode "dev" puts the developer section first; both sections are always included when present.
export function summaryText(sm, mode = "sec") {
  if (!sm || !sm.headline) return "";
  const L = ["■ AI 요약 (" + (sm.date || "") + " " + slotText(sm.slot) + "): " + sm.headline];
  const dev = (sm.dev_points || []).map((p) => "- [개발] " + p.title + ": " + p.text + (p.fix ? " → " + p.fix : "") + ((p.ids || []).length ? " (" + p.ids.join(", ") + ")" : ""));
  const pts = (sm.points || []).map((p) => "- [" + (LV[p.level] || "참고") + "] " + p.title + ": " + p.text + ((p.ids || []).length ? " (" + p.ids.join(", ") + ")" : ""));
  if (mode === "dev") L.push(...dev, ...pts); else L.push(...pts, ...dev);
  if ((sm.actions || []).length) L.push("할 일:", ...sm.actions.map((a) => "  · " + a));
  return L.join("\n");
}
