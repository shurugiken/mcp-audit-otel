import { describe, it, expect } from "vitest";
import {
  getControls,
  getFrameworks,
  getControlsByFramework,
  getControlsForEvent,
  getControl,
  eventControlIndex,
  frameworkCounts,
  getCatalogDocument,
} from "../src/catalog.js";
import { AUDIT_EVENT_NAMES } from "../src/schema.js";

describe("control catalog", () => {
  it("contains the verified counts (8/6/14/7 = 35)", () => {
    const counts = frameworkCounts();
    expect(counts.SOC2).toBe(8);
    expect(counts.HIPAA).toBe(6);
    expect(counts.CMMC).toBe(14);
    expect(counts.DORA).toBe(7);
    expect(getControls().length).toBe(35);
  });

  it("lists the four frameworks in canonical order", () => {
    expect(getFrameworks()).toEqual(["SOC2", "HIPAA", "CMMC", "DORA"]);
  });

  it("every control references only valid event-type members", () => {
    const valid = new Set<string>(AUDIT_EVENT_NAMES);
    for (const c of getControls()) {
      expect(c.events.length).toBeGreaterThan(0);
      for (const e of c.events) expect(valid.has(e)).toBe(true);
    }
  });

  it("every event type maps to at least one control", () => {
    const index = eventControlIndex();
    for (const e of AUDIT_EVENT_NAMES) {
      expect((index[e] ?? []).length).toBeGreaterThan(0);
    }
  });

  it("has unique control ids within each framework", () => {
    for (const fw of getFrameworks()) {
      const ids = getControlsByFramework(fw).map((c) => c.id);
      expect(new Set(ids).size).toBe(ids.length);
    }
  });

  it("every control has a valid basis, confidence, requirement, mapping, and source", () => {
    for (const c of getControls()) {
      expect(["records", "evidences", "feeds"]).toContain(c.basis);
      expect(["high", "medium"]).toContain(c.confidence);
      expect(c.auditRequirement.length).toBeGreaterThan(20);
      expect(c.mcpEventMapping.length).toBeGreaterThan(20);
      expect(c.sourceUrl).toMatch(/^https:\/\//);
    }
  });

  it("getControlsForEvent and getControl work", () => {
    const forToolCall = getControlsForEvent("mcp.audit.tool_call");
    expect(forToolCall.some((c) => c.id === "3.3.1")).toBe(true);
    expect(getControl("164.312(b)", "HIPAA")?.basis).toBe("records");
    expect(getControl("nope")).toBeUndefined();
  });

  it("returns defensive copies (mutation does not leak)", () => {
    const a = getControls();
    const originalLength = a[0]!.events.length;
    a[0]!.events.push("mcp.audit.logging_failure");
    a.push({ ...a[0]! });
    const b = getControls();
    expect(b[0]!.events.length).toBe(originalLength);
    expect(b.length).toBe(35);
  });

  it("getCatalogDocument reflects counts and version", () => {
    const doc = getCatalogDocument();
    expect(doc.controls.length).toBe(35);
    expect(doc.counts.CMMC).toBe(14);
    expect(doc.version).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
