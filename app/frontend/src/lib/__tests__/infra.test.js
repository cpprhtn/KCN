import { describe, expect, it } from "vitest";
import { analyze, attackClass, classify, priority } from "../infra.js";
import { daysAgo } from "../util.js";

const EMPTY = { kev: [], critical: [], updates: [], meta: { generatedAt: new Date().toISOString() } };

describe("infra layers", () => {
  it("puts products in the right layer and drops non-infra ones", () => {
    expect(classify({ vendor: "Fortinet", product: "FortiOS", edge: true })).toBe("edge");
    expect(classify({ vendor: "VMware", product: "vCenter Server" })).toBe("virt");
    expect(classify({ vendor: "Progress", product: "MOVEit Transfer" })).toBe("mft");
    expect(classify({ vendor: "Microsoft", product: "Exchange Server" })).toBe("mail");
    expect(classify({ vendor: "Microsoft", product: "Windows" })).toBe("os");
    expect(classify({ vendor: "Veeam", product: "Backup & Replication" })).toBe("backup");
    expect(classify({ vendor: "ConnectWise", product: "ScreenConnect" })).toBe("mgmt");
    expect(classify({ vendor: "Jenkins", product: "Jenkins" })).toBe("cicd");
    expect(classify({ vendor: "Google", product: "Chromium V8" })).toBe("");
    expect(classify({ vendor: "Oracle", product: "Fusion Middleware" })).toBe("web");
  });
  it("maps CWEs to attack types", () => {
    expect(attackClass({ cwes: ["CWE-287"] })).toBe("인증 우회·접근 제어");
    expect(attackClass({ cwe: "CWE-787" })).toBe("메모리 손상");
    expect(attackClass({})).toBe("(미분류)");
  });
});

describe("patch priority", () => {
  const rce = { av: "N", pr: "N", ui: "N", score: 9.8 };
  it("exploited edge or pre-auth remote is P0", () => {
    expect(priority({ ...rce }, "kev", "edge").p).toBe(0);
    expect(priority({ av: "L", pr: "L", ui: "N", score: 7.8 }, "kev", "virt").p).toBe(0);
  });
  it("exploited local privilege escalation on a server OS is P1", () => {
    expect(priority({ av: "L", pr: "L", ui: "N", score: 7.8 }, "kev", "os").p).toBe(1);
  });
  it("PoC + pre-auth remote is P1, automatable pre-auth remote is P2, the rest P3", () => {
    expect(priority({ ...rce, exploitation: "poc" }, "critical", "web").p).toBe(1);
    expect(priority({ ...rce, score: 9.1, automatable: "yes" }, "critical", "db").p).toBe(2);
    expect(priority({ av: "N", pr: "L", ui: "N", score: 9.0 }, "critical", "cicd").p).toBe(3);
  });
});

describe("analyze", () => {
  it("merges KEV and Critical rows by CVE and counts per layer", () => {
    const d = daysAgo(3);
    const data = {
      ...EMPTY,
      kev: [{ id: "CVE-1", vendor: "Ivanti", product: "Connect Secure", edge: true, added: d, lagDays: 2, av: "N", pr: "N", ui: "N", forensic: true, ransomware: "Known" }],
      critical: [
        { id: "CVE-1", vendor: "Ivanti", product: "Connect Secure", edge: true, published: d, kev: true, epss: 0.9, score: 9.8 },
        { id: "CVE-2", vendor: "Redis", product: "redis", published: d, score: 9.1, av: "N", pr: "L", ui: "N" },
        { id: "CVE-3", vendor: "Google", product: "Chrome", published: d, score: 9.6 },
      ],
    };
    const A = analyze(data, { days: 30 });
    expect(A.rows.map((r) => r.id)).toEqual(["CVE-1", "CVE-2"]);
    expect(A.rows[0].kind).toBe("kev");
    expect(A.rows[0].it.epss).toBe(0.9);
    expect(A.kpi).toMatchObject({ p0: 1, kev7: 1, edgeKev30: 1, forensic: 1, ransomware: 1, lagMedian: 2 });
    const edge = A.layers.find((l) => l.key === "edge");
    expect(edge).toMatchObject({ total: 1, kev: 1, p0: 1, rce: 1 });
    expect(A.layers.find((l) => l.key === "db").total).toBe(1);
  });
});

describe("today's checklist", () => {
  it("lists P0 patches first with steps and an overdue count, then routine checks", async () => {
    const { todayChecks } = await import("../infra.js");
    const data = {
      ...EMPTY,
      kev: [{ id: "CVE-9", vendor: "Fortinet", product: "FortiOS", edge: true, added: daysAgo(5), av: "N", pr: "N", ui: "N", forensic: true, fix: [{ lt: "7.4.5" }] }],
      updates: [{ gid: "g", vendor: "VMware", products: ["vCenter Server"], date: daysAgo(1), cves: ["x"], count: 1, maxScore: 9.8, nRemote: 1, kev: [] }],
    };
    const T = todayChecks(data, analyze(data, { days: 30 }));
    expect(T[0]).toMatchObject({ id: "cve:CVE-9", level: 0, overdue: 4 });
    expect(T[0].steps.join(" ")).toContain("7.4.5 이상으로");
    expect(T[0].steps.join(" ")).toContain("인터넷 노출");
    expect(T.map((t) => t.id)).toEqual(["cve:CVE-9", "upd:g", "r:edge", "r:patch"]);
  });
});
