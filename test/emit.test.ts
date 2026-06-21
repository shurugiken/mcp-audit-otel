import { describe, it, expect } from "vitest";
import { SeverityNumber } from "@opentelemetry/api-logs";
import { emitAuditEvent, buildAuditAttributes, captureTraceContext } from "../src/emit.js";
import { SCHEMA_VERSION, type AuditEvent } from "../src/schema.js";
import { stubLogger } from "./helpers.js";

const success: AuditEvent = {
  schema_version: SCHEMA_VERSION,
  event_name: "mcp.audit.tool_call",
  timestamp: 1_700_000_000_000,
  outcome: "success",
  mcp_method: "tools/call",
  actor_id: "client-1",
  actor_roles: ["analyst"],
  target: "search_db",
  session_id: "sess-9",
  params_digest: "sha256:deadbeef",
};

describe("buildAuditAttributes", () => {
  it("maps fields to reused semantic-convention keys", () => {
    const a = buildAuditAttributes(success);
    expect(a["user.id"]).toBe("client-1");
    expect(a["user.roles"]).toEqual(["analyst"]);
    expect(a["mcp.method.name"]).toBe("tools/call");
    expect(a["rpc.method"]).toBe("tools/call");
    expect(a["rpc.system"]).toBe("jsonrpc");
    expect(a["gen_ai.system"]).toBe("mcp");
    expect(a["gen_ai.tool.name"]).toBe("search_db");
    expect(a["mcp.session.id"]).toBe("sess-9");
    expect(a["session.id"]).toBe("sess-9");
    expect(a["mcp.audit.params.digest"]).toBe("sha256:deadbeef");
    expect(a["mcp.audit.outcome"]).toBe("success");
    expect(a["mcp.audit.schema.version"]).toBe(SCHEMA_VERSION);
  });

  it("routes target to mcp.resource.uri for resource events", () => {
    const a = buildAuditAttributes({
      ...success,
      event_name: "mcp.audit.resource_read",
      mcp_method: "resources/read",
      target: "file:///etc/data",
    });
    expect(a["mcp.resource.uri"]).toBe("file:///etc/data");
    expect(a["gen_ai.tool.name"]).toBeUndefined();
  });

  it("omits error.type on success and sets it on failure", () => {
    expect(buildAuditAttributes(success)["error.type"]).toBeUndefined();
    const fail = buildAuditAttributes({
      ...success,
      outcome: "failure",
      error_type: "jsonrpc_-32001",
    });
    expect(fail["error.type"]).toBe("jsonrpc_-32001");
  });
});

describe("emitAuditEvent", () => {
  it("emits a LogRecord with eventName, INFO severity, attributes, and context", () => {
    const { logger, records } = stubLogger();
    emitAuditEvent(success, { logger });
    expect(records).toHaveLength(1);
    const r = records[0]!;
    expect(r.eventName).toBe("mcp.audit.tool_call");
    expect(r.severityNumber).toBe(SeverityNumber.INFO);
    expect(r.timestamp).toBe(success.timestamp);
    expect(r.attributes?.["user.id"]).toBe("client-1");
    expect(r.context).toBeDefined();
  });

  it("uses WARN severity for auth_failure and ERROR for other failures", () => {
    const { logger, records } = stubLogger();
    emitAuditEvent(
      { ...success, event_name: "mcp.audit.auth_failure", mcp_method: "auth", outcome: "failure", error_type: "auth_denied", target: undefined },
      { logger },
    );
    emitAuditEvent(
      { ...success, outcome: "failure", error_type: "jsonrpc_-32603" },
      { logger },
    );
    expect(records[0]!.severityNumber).toBe(SeverityNumber.WARN);
    expect(records[1]!.severityNumber).toBe(SeverityNumber.ERROR);
  });

  it("uses ERROR severity for logging_failure regardless of outcome", () => {
    const { logger, records } = stubLogger();
    emitAuditEvent(
      { ...success, event_name: "mcp.audit.logging_failure", mcp_method: "logging/setLevel", outcome: "success", target: undefined },
      { logger },
    );
    expect(records[0]!.severityNumber).toBe(SeverityNumber.ERROR);
  });

  it("omits context when correlateTrace is false", () => {
    const { logger, records } = stubLogger();
    emitAuditEvent(success, { logger, correlateTrace: false });
    expect(records[0]!.context).toBeUndefined();
  });

  it("throws on an invalid event (loud, not silent)", () => {
    const { logger } = stubLogger();
    expect(() =>
      emitAuditEvent({ ...success, outcome: "failure" } as AuditEvent, { logger }),
    ).toThrow();
  });
});

describe("captureTraceContext", () => {
  it("returns {} when there is no active span", () => {
    expect(captureTraceContext()).toEqual({});
  });
});
