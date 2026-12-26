import { describe, expect, it } from "vitest";
import { formatMemoryWarning, isEnabled } from "./optionsUtils";
import { navGroups } from "../shell/nav";

describe("options UI helpers", () => {
  it("recognizes supported enabled values", () => { expect(isEnabled("yes")).toBe(true); expect(isEnabled("no")).toBe(false); });
  it("explains double-buffer memory when backend warning is missing", () => { expect(formatMemoryWarning(undefined, "256m")).toContain("2×"); });
  it("exposes Opsi as a navigable system item", () => { expect(navGroups.flatMap(g => g.items).find(item => item.label === "Opsi")?.to).toBe("/options"); });
});
