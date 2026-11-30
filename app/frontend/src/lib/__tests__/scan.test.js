import { describe, expect, it } from "vitest";
import { baseVersion, cmpVersion, fixFor, isAffected } from "../version.js";
import { detect, parseDeps } from "../deps.js";
import { scanDeps } from "../scan.js";
import { stackMatcher } from "../stack.js";

describe("version", () => {
  it("orders semver and pre-releases", () => {
    expect(cmpVersion("1.2.10", "1.2.9")).toBe(1);
    expect(cmpVersion("1.0.0-beta.2", "1.0.0")).toBe(-1);
    expect(cmpVersion("1.0.0-beta.2", "1.0.0-beta.10")).toBe(-1);
    expect(cmpVersion("v2.0", "2.0.0")).toBe(0);
    expect(cmpVersion("1.0rc1", "1.0")).toBe(-1);
  });
  it("reads manifest specs", () => {
    expect(baseVersion("^19.0.0")).toEqual({ v: "19.0.0", exact: false });
    expect(baseVersion("15.1.0")).toEqual({ v: "15.1.0", exact: true });
    expect(baseVersion("*")).toBe(null);
  });
  it("checks GHSA ranges", () => {
    const r = [["0", "1.4.2", null], ["2.0.0", "2.1.5", null]];
    expect(isAffected("1.4.1", r)).toBe(true);
    expect(isAffected("1.4.2", r)).toBe(false);
    expect(isAffected("1.9.0", r)).toBe(false);
    expect(isAffected("2.1.0", r)).toBe(true);
    expect(isAffected("3.0.0", [["0", null, "3.0.0"]])).toBe(true);
    expect(isAffected(null, r)).toBe(null);
  });
  it("falls back to fixed versions of the same major line", () => {
    expect(isAffected("14.2.0", null, ["14.2.25", "15.2.3"])).toBe(true);
    expect(isAffected("15.3.0", null, ["14.2.25", "15.2.3"])).toBe(false);
    expect(fixFor("14.2.0", ["15.2.3", "14.2.25"])).toBe("14.2.25");
  });
});

describe("deps", () => {
  it("detects formats", () => {
    expect(detect('{"lockfileVersion":3,"packages":{}}')).toBe("package-lock.json");
    expect(detect("", "requirements.txt")).toBe("requirements.txt");
    expect(detect("module example.com/x\n\ngo 1.22")).toBe("go.mod");
  });
  it("parses package.json and lockfiles", () => {
    const pj = parseDeps(JSON.stringify({ dependencies: { next: "15.1.0", react: "^19.0.0" }, devDependencies: { vite: "6.0.7" } }), "package.json");
    expect(pj.deps.find((d) => d.n === "next")).toMatchObject({ e: "npm", n: "next", v: "15.1.0", exact: true, dev: false });
    expect(pj.deps.find((d) => d.n === "react").spec).toBe("^19.0.0");
    expect(pj.deps.find((d) => d.n === "vite").dev).toBe(true);
    const lock = parseDeps(JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/@scope/a": { version: "1.0.0" }, "node_modules/b/node_modules/c": { version: "2.0.0", dev: true } } }));
    expect(lock.deps.map((d) => d.n).sort()).toEqual(["@scope/a", "c"]);
  });
  it("parses requirements, pyproject and go.mod", () => {
    const rq = parseDeps("Django==4.2.1\nrequests>=2.31  # http\n-r other.txt\nfastapi[all]~=0.110\n", "requirements.txt");
    expect(rq.deps).toContainEqual({ e: "PyPI", n: "Django", v: "4.2.1", exact: true, dev: false });
    expect(rq.deps.find((d) => d.n === "fastapi").v).toBe("0.110");
    const pp = parseDeps('[project]\ndependencies = ["httpx>=0.27", "pydantic==2.7.0"]\n\n[tool.poetry.dependencies]\npython = "^3.11"\nflask = { version = "3.0.0" }\n', "pyproject.toml");
    expect(pp.deps.map((d) => d.n).sort()).toEqual(["flask", "httpx", "pydantic"]);
    const go = parseDeps("module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\nrequire golang.org/x/net v0.20.0\n", "go.mod");
    expect(go.deps.map((d) => d.n + "@" + d.v)).toEqual(["github.com/gin-gonic/gin@1.9.1", "golang.org/x/net@0.20.0"]);
  });
});

describe("scanDeps", () => {
  const pkg = {
    ghsa: [{ id: "GHSA-aaaa-bbbb-cccc", sev: "C", kev: false, p: [{ e: "npm", n: "next", fix: ["15.2.3"], r: [["15.0.0", "15.2.3", null]] }] }],
    mal: [{ id: "MAL-2026-1", e: "PyPI", n: "Req_Uests", v: [] }],
  };
  it("sorts deps into malicious / vulnerable / check / clean", () => {
    const deps = [
      { e: "npm", n: "next", v: "15.1.0", exact: true },
      { e: "npm", n: "react", v: "19.0.0", exact: true },
      { e: "PyPI", n: "req-uests", v: "1.0", exact: true },
    ];
    const r = scanDeps(deps, pkg);
    expect(r.vuln).toHaveLength(1);
    expect(r.vuln[0].fix).toBe("15.2.3");
    expect(r.mal).toHaveLength(1);
    expect(r.clean).toBe(1);
  });
  it("puts range-only versions under check", () => {
    const r = scanDeps([{ e: "npm", n: "next", v: "15.1.0", exact: false }], pkg);
    expect(r.check).toHaveLength(1);
  });
});

describe("stackMatcher", () => {
  it("matches whole words on vendor/product and package names", () => {
    const m = stackMatcher({ terms: ["Fortinet", "Next.js"], pkgs: [{ e: "npm", n: "lodash" }] });
    expect(m({ vendor: "Fortinet", product: "FortiOS" }, "kev")).toBe("Fortinet");
    expect(m({ vendor: "Fortinetx", product: "a" }, "kev")).toBe("");
    expect(m({ p: [{ e: "npm", n: "lodash" }] }, "ghsa")).toBe("lodash");
    expect(m({ title: "Next.js 미들웨어 인증 우회 취약점" }, "rss")).toBe("Next.js");
  });
});
