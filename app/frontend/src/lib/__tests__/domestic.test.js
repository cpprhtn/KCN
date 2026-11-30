import { describe, expect, it } from "vitest";
import { domesticItems, urgentDomestic } from "../domestic.js";
import { computeVerdict } from "../verdict.js";
import { daysAgo } from "../util.js";

const d = (n) => daysAgo(n);
const data = {
  kev: [{ id: "CVE-2026-0001", vendor: "X", product: "Y", added: d(30) }],
  critical: [],
  kisa: [
    { ntt: "1", title: "Synology NAS 대상 랜섬웨어 공격 주의 권고", date: d(1), url: "u1", cves: [], kind: "notice", vendor: "Synology" },
    { ntt: "2", title: "OpenSSH 보안 업데이트 권고", date: d(2), url: "u2", cves: ["CVE-2026-0001"], kind: "update", vendor: "OpenSSH", body: "□ 개요\no 업데이트 발표" },
    { ntt: "3", title: "에스티이지 제품 보안 업데이트 권고", date: d(2), url: "u3", cves: [], kind: "update", vendor: "에스티이지", body: "o 공격자가 악용할 수 있는 취약점" },
  ],
  rss: { feeds: [{ name: "knvd-notice", group: "knvd", label: "KNVD 보안공지" }, { name: "zdi", group: "intel" }], items: [
    { feed: "knvd-notice", id: "a", title: "OpenSSH 보안 업데이트 권고", date: d(2), link: "k1", cves: ["CVE-2026-0001"], body: "" },
    { feed: "knvd-notice", id: "b", title: "국산 그룹웨어 취약점 보안 공지", date: d(3), link: "k2", cves: [], body: "" },
    { feed: "zdi", id: "z", title: "intel", date: d(1), link: "z", cves: [], body: "" },
  ] },
  ko: {}, updates: [], changes: [], pkg: { ghsa: [], mal: [] },
};

describe("domesticItems", () => {
  it("merges the same notice from KISA and KNVD and skips global feeds", () => {
    const items = domesticItems(data);
    expect(items).toHaveLength(4);
    const ssh = items.find((n) => n.title.startsWith("OpenSSH"));
    expect(ssh.keys).toEqual(["kisa:2", "rss:knvd-notice:a"]);
    expect(ssh.srcs).toEqual(["kisa", "knvd-notice"]);
  });
});

describe("urgent domestic notices", () => {
  it("picks urgent wording and KEV CVEs, not ordinary update notices", () => {
    const u = urgentDomestic(data, {}, d(7));
    expect(u.map((x) => x.n.key).sort()).toEqual(["kisa:1", "kisa:2"]);
    expect(u.every((x) => x.exploit)).toBe(true);
  });
  it("drops notices marked done under either key", () => {
    expect(urgentDomestic(data, { "rss:knvd-notice:a": 1 }, d(7)).map((x) => x.n.key)).toEqual(["kisa:1"]);
  });
  it("puts them in the verdict", () => {
    const v = computeVerdict(data, {});
    expect(v.all.map((r) => r.pillText)).toEqual(["국내 긴급", "국내 긴급"]);
    expect(v.cls).toBe("p1");
  });
});
