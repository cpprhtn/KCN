import { describe, expect, it } from "vitest";
import { rangeOverlaps, specRange } from "../version.js";
import { parseDeps } from "../deps.js";
import { scanDeps } from "../scan.js";

describe("manifest ranges", () => {
  it("reads npm and PEP 440 specs", () => {
    expect(specRange("^1.0.0")).toEqual({ lo: "1.0.0", hi: "2" });
    expect(specRange("^0.4.1")).toEqual({ lo: "0.4.1", hi: "0.5" });
    expect(specRange("~1.2.3")).toEqual({ lo: "1.2.3", hi: "1.3" });
    expect(specRange("~=1.4.2")).toEqual({ lo: "1.4.2", hi: "1.5" });
    expect(specRange(">=2.0,<3")).toEqual({ lo: "2.0", hi: "3" });
    expect(specRange(">=2.31")).toEqual({ lo: "2.31", hi: null });
    expect(specRange("1.2.3").exact).toBe(true);
  });
  it("catches a vulnerable window inside a caret range (was a false negative)", () => {
    const r = [["1.4.0", "1.6.0", null]];
    expect(rangeOverlaps("^1.0.0", r)).toBe(true);
    expect(rangeOverlaps("^2.0.0", r)).toBe(false);
    expect(rangeOverlaps("~1.2.0", r)).toBe(false);
    const pkg = { ghsa: [{ id: "GHSA-a", sev: "C", p: [{ e: "npm", n: "lib", fix: ["1.6.0"], r }] }], mal: [] };
    const res = scanDeps(parseDeps('{"dependencies":{"lib":"^1.0.0"}}', "package.json").deps, pkg);
    expect(res.check).toHaveLength(1);
    expect(res.covered).toBe(1);
  });
});

describe("lockfiles", () => {
  it("parses pnpm, yarn, poetry and uv lockfiles", () => {
    const pnpm = "lockfileVersion: '9.0'\n\npackages:\n\n  '@scope/a@1.2.3':\n    resolution: {}\n  next@15.1.0:\n    resolution: {}\n";
    expect(parseDeps(pnpm, "pnpm-lock.yaml").deps.map((d) => d.n + "@" + d.v)).toEqual(["@scope/a@1.2.3", "next@15.1.0"]);
    const yarn = '# yarn lockfile v1\n\n"react@^18.0.0", react@^18.2.0:\n  version "18.3.1"\n\n"@babel/core@^7.0.0":\n  version "7.24.0"\n';
    expect(parseDeps(yarn, "yarn.lock").deps.map((d) => d.n + "@" + d.v)).toEqual(["react@18.3.1", "@babel/core@7.24.0"]);
    const poetry = '[[package]]\nname = "django"\nversion = "4.2.1"\n\n[[package]]\nname = "pytest"\nversion = "8.0.0"\ncategory = "dev"\n';
    const p = parseDeps(poetry, "poetry.lock").deps;
    expect(p.map((d) => d.n + "@" + d.v)).toEqual(["django@4.2.1", "pytest@8.0.0"]);
    expect(p[1].dev).toBe(true);
    expect(parseDeps('version = 1\nrequires-python = ">=3.11"\n\n[[package]]\nname = "httpx"\nversion = "0.27.0"\n').fmt).toBe("uv.lock");
  });
  it("keeps every version of a package found in a lockfile", () => {
    const lock = { lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" }, "node_modules/b/node_modules/a": { version: "2.0.0" } } };
    expect(parseDeps(JSON.stringify(lock)).deps.map((d) => d.v).sort()).toEqual(["1.0.0", "2.0.0"]);
  });
});
