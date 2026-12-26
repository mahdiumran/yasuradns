import { describe, expect, it } from "vitest";
import guide from "../../../docs/panduan.md?raw";
import { parseSections } from "./docs";

describe("Dokumentasi", () => {
  it("splits sections and keeps tables and code", () => {
    const s = parseSections("# Judul\n\nintro\n\n## Satu\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n## Dua\n\n```sh\n## bukan judul\n```\n");
    expect(s.map((x) => x.title)).toEqual(["Pengantar", "Satu", "Dua"]);
    expect(s[1].html).toContain("<table>");
    expect(s[2].html).toContain("## bukan judul");
  });
  it("renders the real guide without swallowing <placeholders> as HTML tags", () => {
    const sections = parseSections(guide);
    expect(sections[0].title).toBe("Panduan harian");
    expect(guide).not.toMatch(/sudo |install\.sh|make build/); // server administration belongs in runbook.md
    const box = document.createElement("div");
    box.innerHTML = sections.map((x) => x.html).join("");
    const allowed = new Set("H3 H4 P A UL OL LI TABLE THEAD TBODY TR TH TD PRE CODE STRONG EM BR HR BLOCKQUOTE".split(" "));
    expect([...box.querySelectorAll("*")].map((e) => e.tagName).filter((t) => !allowed.has(t))).toEqual([]);
  });
});
