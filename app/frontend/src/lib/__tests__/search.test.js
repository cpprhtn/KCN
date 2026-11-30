import { describe, expect, it } from "vitest";
import { searchAll } from "../search.js";
import { collectCve } from "../cvedetail.js";

const data = {
  kev: [{ id: "CVE-2026-0001", vendor: "Fortinet", product: "FortiOS", name: "FortiOS auth bypass", summary: "", added: "2026-11-20", due: "2026-12-11", action: "Apply mitigations", refs: ["https://fortiguard.com/psirt/1"], fix: [], cwes: [] }],
  critical: [{ id: "CVE-2026-0002", vendor: "Acme", product: "Gateway", summary: "RCE in gateway", published: "2026-11-25", score: 9.8, exploitation: "poc", fix: [{ from: "1.0", lt: "1.4.2" }], refs: [] }],
  updates: [{ gid: "Microsoft:2026-11-12", vendor: "Microsoft", date: "2026-11-12", products: ["Windows"], cves: ["CVE-2026-0003"], refs: [], items: [{ id: "CVE-2026-0003", score: 8.1, product: "Windows", d: "Windows bug" }] }],
  pkg: { ghsa: [{ id: "GHSA-aaaa-bbbb-cccc", cve: "CVE-2026-0002", s: "gateway lib", pub: "2026-11-26", p: [{ e: "npm", n: "acme-gw", fix: ["1.4.2"] }] }], mal: [{ id: "MAL-2026-9", e: "npm", n: "fortios-sdk", pub: "2026-11-27" }] },
  kisa: [{ ntt: 1, title: "Fortinet 제품 보안 업데이트 권고", vendor: "Fortinet", date: "2026-11-21", url: "https://boho", cves: ["CVE-2026-0001"] }],
  rss: { feeds: [{ name: "knvd-notice", group: "knvd" }, { name: "zdi", group: "intel", kind: "exploit", label: "ZDI" }], items: [
    { feed: "zdi", id: "z1", title: "Acme Gateway RCE", body: "", cves: ["CVE-2026-0002"], date: "2026-11-26", link: "https://zdi" },
    { feed: "knvd-notice", id: "k1", title: "FortiOS 취약점", body: "", cves: [], date: "2026-11-21", link: "https://knvd" },
  ] },
  changes: [{ date: "2026-11-26", items: [{ type: "crit_poc", id: "CVE-2026-0002" }] }],
  ko: {},
};

describe("searchAll", () => {
  it("groups hits across datasets", () => {
    const g = searchAll(data, null, "forti");
    expect(g.map((x) => x.key)).toEqual(["kev", "mal", "domestic"]);
    expect(g.find((x) => x.key === "domestic").total).toBe(2);
    expect(searchAll(data, null, "windows")[0].key).toBe("upd");
    expect(searchAll(data, null, "  ")).toEqual([]);
  });
});

describe("collectCve", () => {
  it("joins every source of one CVE", () => {
    const d = collectCve(data, { points: [{ title: "게이트웨이", text: "x", ids: ["CVE-2026-0002"] }] }, "cve-2026-0002");
    expect(d.found).toBe(true);
    expect(d.info.score).toBe(9.8);
    expect(d.ghsa).toHaveLength(1);
    expect(d.intel).toHaveLength(1);
    expect(d.points).toHaveLength(1);
    expect(d.timeline.map((t) => t.text)).toContain("공격 코드(PoC) 공개");
  });
  it("uses KEV data first and lists the required action", () => {
    const d = collectCve(data, null, "CVE-2026-0001");
    expect(d.kev.action).toBe("Apply mitigations");
    expect(d.kisa).toHaveLength(1);
    expect(d.timeline[d.timeline.length - 1].text).toBe("미 연방기관 조치 기한");
  });
  it("reports unknown ids as not found", () => {
    expect(collectCve(data, null, "CVE-2020-9999").found).toBe(false);
  });
});
