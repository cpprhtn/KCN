import { describe, expect, it } from "vitest";
import { buildCsv } from "../list.js";
import { summaryText } from "../report.js";

describe("CSV", () => {
  it("adds Korean summary, fixed versions, EPSS and advisory url", () => {
    const data = { ko: { "CVE-1": { t: "한국어 요약" } } };
    const csv = buildCsv("kev", [{ id: "CVE-1", vendor: "V", product: "P", epss: 0.42, epssP: 0.98, fix: [{ from: "1.0", lt: "1.2" }], refs: ["https://v/adv"], action: "Patch, now" }], data);
    const [head, row] = csv.replace(/^﻿/, "").split("\n");
    const cols = head.split(",");
    const cells = [];
    let cur = "", q = false;
    for (const ch of row) {
      if (ch === '"') { q = !q; cur += ch; } else if (ch === "," && !q) { cells.push(cur); cur = ""; } else cur += ch;
    }
    cells.push(cur);
    const val = (name) => cells[cols.indexOf(name)];
    expect(cols).toContain("ko_summary");
    expect(val("ko_summary")).toBe("한국어 요약");
    expect(val("epss")).toBe("0.42");
    expect(val("fixed_version")).toBe("1.0 ~ 1.2 미만 영향 → 1.2 이상으로 업데이트");
    expect(val("vendor_advisory_url")).toBe("https://v/adv");
    expect(val("required_action")).toBe('"Patch, now"');
  });
});

describe("summaryText", () => {
  const sm = { date: "2026-11-30", slot: "07:00", headline: "헤드라인", actions: ["패치"],
    points: [{ level: "urgent", title: "A", text: "a", ids: ["CVE-1"] }], dev_points: [{ title: "D", text: "d", fix: "next 15.2.3 이상" }] };
  it("puts general points first in sec mode and developer points first in dev mode", () => {
    const s = summaryText(sm).split("\n");
    expect(s[0]).toBe("■ AI 요약 (2026-11-30 오전 7시): 헤드라인");
    expect(s[1]).toBe("- [지금] A: a (CVE-1)");
    expect(s[2]).toBe("- [개발] D: d → next 15.2.3 이상");
    expect(summaryText(sm, "dev").split("\n")[1]).toMatch(/^- \[개발\]/);
    expect(summaryText(null)).toBe("");
  });
});
