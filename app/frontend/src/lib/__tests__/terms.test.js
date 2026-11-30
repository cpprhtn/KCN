import { describe, expect, it } from "vitest";
import { GLOSSARY, termLabel, TERMS } from "../terms.js";

describe("terms", () => {
  it("swaps to plain wording in developer mode", () => {
    expect(termLabel("rce", "sec")).toBe("인증 없이 원격");
    expect(termLabel("rce", "dev")).toBe("인터넷에서 로그인 없이 공격 가능");
    expect(termLabel("epss", "sec", 0.342)).toBe("EPSS 34%");
    expect(termLabel("epss", "dev", 0.031)).toBe("30일 내 공격 가능성 3.1%");
    expect(termLabel("cvss", "dev", 9.8)).toBe("심각도 9.8/10");
  });
  it("has a tip for every term and a title for every glossary entry", () => {
    Object.values(TERMS).forEach((t) => expect(t.tip.length).toBeGreaterThan(10));
    GLOSSARY.forEach((k) => expect(TERMS[k].gloss).toBeTruthy());
  });
});
