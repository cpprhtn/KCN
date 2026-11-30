import { describe, expect, it } from "vitest";
import { GLOSSARY, termLabel, termTip, TERMS } from "../terms.js";

describe("terms", () => {
  it("labels badges and leads the tip with a plain rewording", () => {
    expect(termLabel("rce")).toBe("인증 없이 원격");
    expect(termLabel("epss", 0.342)).toBe("EPSS 34%");
    expect(termLabel("cvss", 9.8)).toBe("CVSS 9.8");
    expect(termTip("rce")).toMatch(/^쉽게 말해 '인터넷에서 로그인 없이 공격 가능'\. /);
    expect(termTip("epss", 0.031)).toMatch(/^쉽게 말해 '30일 내 공격 가능성 3\.1%'\. /);
    expect(termTip("mt")).toMatch(/^쉽게 말해 '자동 번역'/);
    expect(termTip("pending")).toBe(TERMS.pending.tip);   // same wording: no rewording line
  });
  it("has a tip for every term and a title for every glossary entry", () => {
    Object.values(TERMS).forEach((t) => expect(t.tip.length).toBeGreaterThan(10));
    GLOSSARY.forEach((k) => expect(TERMS[k].gloss).toBeTruthy());
  });
});
