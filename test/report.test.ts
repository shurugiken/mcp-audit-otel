import { describe, it, expect } from "vitest";
import {
  computeCoverage,
  renderReportMarkdown,
  renderReportJson,
} from "../src/report.js";
import { SCHEMA_VERSION, type AuditEvent } from "../src/schema.js";

function ev(partial: Partial<AuditEvent>): AuditEvent {
  return {
    schema_version: SCHEMA_VERSION,
    event_name: "mcp.audit.tool_call",
    timestamp: 1_700_000_000_000,
    outcome: "success",
    mcp_method: "tools/call",
    actor_id: "client-1",
    ...partial,
  } as AuditEvent;
}

const events: AuditEvent[] = [
  ev({ timestamp: 1_700_000_000_000, actor_id: "a" }),
  ev({ timestamp: 1_700_000_100_000, actor_id: "b" }),
  ev({
    event_name: "mcp.audit.auth_failure",
    mcp_method: "auth",
    outcome: "failure",
    error_type: "auth_denied",
    actor_id: "a",
    timestamp: 1_700_000_050_000,
  }),
];

describe("computeCoverage", () => {
  it("summarizes events, actors, failures, and time range", () => {
    const r = computeCoverage(events);
    expect(r.summary.totalEvents).toBe(3);
    expect(r.summary.uniqueActors).toBe(2);
    expect(r.summary.failures).toBe(1);
    expect(r.summary.eventTypeCounts["mcp.audit.tool_call"]).toBe(2);
    expect(r.summary.firstTimestamp).toBe(new Date(1_700_000_000_000).toISOString());
    expect(r.summary.lastTimestamp).toBe(new Date(1_700_000_100_000).toISOString());
  });

  it("marks controls touched when an observed event contributes", () => {
    const r = computeCoverage(events);
    const cmmc = r.frameworks.find((f) => f.framework === "CMMC")!;
    expect(cmmc.total).toBe(14);
    expect(cmmc.touched).toBeGreaterThan(0);
    const c331 = cmmc.controls.find((c) => c.control.id === "3.3.1")!;
    expect(c331.touched).toBe(true);
    expect(c331.eventCount).toBe(3);
  });

  it("reports zero coverage for an empty log", () => {
    const r = computeCoverage([]);
    expect(r.summary.totalEvents).toBe(0);
    expect(r.frameworks.every((f) => f.touched === 0)).toBe(true);
    expect(r.summary.firstTimestamp).toBeUndefined();
  });
});

describe("renderReportMarkdown", () => {
  it("includes summary, per-framework sections, and the honesty boundary", () => {
    const md = renderReportMarkdown(computeCoverage(events));
    expect(md).toContain("# MCP Audit — Control Coverage Report");
    expect(md).toContain("SOC 2 (AICPA TSC)");
    expect(md).toContain("CMMC L2 / NIST SP 800-171 Rev. 2");
    expect(md).toContain("not a compliance attestation");
    expect(md).toContain("records");
    expect(md).toContain("evidences");
    expect(md).toContain("feeds");
  });
});

describe("renderReportJson", () => {
  it("produces parseable JSON", () => {
    const json = renderReportJson(computeCoverage(events));
    const parsed = JSON.parse(json);
    expect(parsed.frameworks).toHaveLength(4);
    expect(parsed.summary.totalEvents).toBe(3);
  });
});
