import { describe, expect, it } from "vitest";
import { GROUPS, groupOf, viewsOf } from "../nav.js";
import { VIEWS } from "../AppContext.jsx";

describe("menu groups", () => {
  it("has five groups covering every routable view except search and the CVE page", () => {
    expect(GROUPS).toHaveLength(5);
    const inMenu = GROUPS.flatMap((g) => g.views.map(([v]) => v));
    expect(new Set(inMenu)).toEqual(new Set(VIEWS.filter((v) => v !== "search" && v !== "cve")));
  });
  it("reorders products for developers", () => {
    const g = groupOf("scan");
    expect(viewsOf(g, "dev")[0][0]).toBe("pkg");
    expect(viewsOf(g, "sec")[0][0]).toBe("upd");
    expect(new Set(viewsOf(g, "dev").map(([v]) => v))).toEqual(new Set(viewsOf(g, "sec").map(([v]) => v)));
  });
});
