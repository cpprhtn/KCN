import { describe, expect, it } from "vitest";
import { GROUPS, groupOf, groupsFor, MOBILE_FIRST } from "../nav.js";
import { VIEWS } from "../AppContext.jsx";

describe("left menu", () => {
  it("covers every routable view except search and the CVE page, each in one item", () => {
    expect(GROUPS).toHaveLength(9);
    const inMenu = GROUPS.flatMap((g) => g.views.map(([v]) => v));
    expect(new Set(inMenu).size).toBe(inMenu.length);
    expect(new Set(inMenu)).toEqual(new Set(VIEWS.filter((v) => v !== "search" && v !== "cve")));
  });
  it("puts daily screens at the top level: CISA advisories and KEV in one click", () => {
    expect(groupOf("intel").views[0][0]).toBe("intel");       // 해외 권고 opens 공식 권고 first
    expect(groupOf("kev").views).toHaveLength(1);
    expect(groupOf("scan").views).toHaveLength(1);
  });
  it("only reorders between modes", () => {
    const sec = groupsFor("sec").map((g) => g.key), dev = groupsFor("dev").map((g) => g.key);
    expect(new Set(sec)).toEqual(new Set(dev));
    expect(sec.slice(0, MOBILE_FIRST)).toEqual(["brief", "kev", "critical", "domestic"]);
    expect(dev.slice(0, MOBILE_FIRST)).toEqual(["brief", "scan", "pkg", "critical"]);
  });
});
