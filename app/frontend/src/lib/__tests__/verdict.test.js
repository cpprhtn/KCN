import { describe, expect, it } from "vitest";
import { computeVerdict, reportText } from "../verdict.js";
import { daysAgo } from "../util.js";

globalThis.location = globalThis.location || { origin: "https://kcn.example", pathname: "/" };

const kev = (i) => ({ id: "CVE-2026-" + (1000 + i), vendor: "V", product: "P" + i, added: daysAgo(1), fix: [] });
const data = {
  meta: { generatedAt: new Date().toISOString() },
  kev: [1, 2, 3, 4, 5].map(kev), critical: [], updates: [], changes: [], ko: {}, pkg: { ghsa: [], mal: [] },
  kisa: [{ ntt: "9", title: "Synology NAS 대상 랜섬웨어 공격 주의 권고", date: daysAgo(1), url: "u", cves: [], kind: "notice", vendor: "Synology" }],
  rss: { feeds: [], items: [] },
};

describe("verdict", () => {
  it("keeps the first domestic notice on screen on a busy KEV day", () => {
    const v = computeVerdict(data, {});
    expect(v.shown.map((r) => r.kind)).toContain("kisa");
    expect(v.all).toHaveLength(6);
  });
  it("gives every row a reason", () => {
    const v = computeVerdict(data, {});
    expect(v.all.every((r) => r.why)).toBe(true);
    expect(v.all.find((r) => r.kind === "kisa").why).toBe("제목에 '랜섬웨어'");
  });
  it("still reports checked items, marked, instead of an empty report", () => {
    const done = Object.fromEntries(data.kev.map((k) => [k.id, 1]).concat([["kisa:9", 1]]));
    expect(computeVerdict(data, done).all).toHaveLength(0);
    const text = reportText(data, computeVerdict(data, {}), { done });
    expect(text).toContain("CVE-2026-1001 (확인함)");
    expect(text).toContain("랜섬웨어 공격 주의 권고 (확인함)");
    expect(text).toContain("근거: CISA KEV 등재");
  });
});
