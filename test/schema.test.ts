import { describe, it, expect } from "vitest";
import {
  validateAuditEvent,
  safeValidateAuditEvent,
  SCHEMA_VERSION,
  AUDIT_EVENT_NAMES,
  type AuditEvent,
} from "../src/schema.js";

const base: AuditEvent = {
  schema_version: SCHEMA_VERSION,
  event_name: "mcp.audit.tool_call",
  timestamp: 1_700_000_000_000,
  outcome: "success",
  mcp_method: "tools/call",
  actor_id: "client-1",
};

describe("auditEventSchema", () => {
  it("accepts a minimal valid success event", () => {
    expect(() => validateAuditEvent(base)).not.toThrow();
  });

  it("accepts a valid failure event with error_type", () => {
    const e = { ...base, outcome: "failure", error_type: "jsonrpc_-32001" };
    expect(() => validateAuditEvent(e)).not.toThrow();
  });

  it("rejects a dynamic / unknown event_name", () => {
    const e = { ...base, event_name: "mcp.audit.tool_call:do_thing" };
    expect(safeValidateAuditEvent(e).success).toBe(false);
  });

  it("requires error_type when outcome is failure", () => {
    const e = { ...base, outcome: "failure" };
    const r = safeValidateAuditEvent(e);
    expect(r.success).toBe(false);
  });

  it("forbids error_type when outcome is success", () => {
    const e = { ...base, error_type: "should_not_be_here" };
    const r = safeValidateAuditEvent(e);
    expect(r.success).toBe(false);
  });

  it("rejects unknown keys (strict)", () => {
    const e = { ...base, surprise: 1 };
    expect(safeValidateAuditEvent(e).success).toBe(false);
  });

  it("rejects a non-positive / non-integer timestamp", () => {
    expect(safeValidateAuditEvent({ ...base, timestamp: -1 }).success).toBe(false);
    expect(safeValidateAuditEvent({ ...base, timestamp: 1.5 }).success).toBe(false);
  });

  it("rejects a malformed trace_id / span_id", () => {
    expect(safeValidateAuditEvent({ ...base, trace_id: "xyz" }).success).toBe(false);
    expect(safeValidateAuditEvent({ ...base, span_id: "ABCDEF" }).success).toBe(false);
  });

  it("accepts well-formed trace/span ids", () => {
    const e = {
      ...base,
      trace_id: "0af7651916cd43dd8448eb211c80319c",
      span_id: "b7ad6b7169203331",
    };
    expect(safeValidateAuditEvent(e).success).toBe(true);
  });

  it("requires actor_id and mcp_method", () => {
    expect(safeValidateAuditEvent({ ...base, actor_id: "" }).success).toBe(false);
    expect(safeValidateAuditEvent({ ...base, mcp_method: "" }).success).toBe(false);
  });

  it("exposes a 13-event taxonomy with no duplicates", () => {
    expect(AUDIT_EVENT_NAMES.length).toBe(13);
    expect(new Set(AUDIT_EVENT_NAMES).size).toBe(13);
  });
});
