import { describe, it, expect, beforeEach, vi } from "vitest";
import { SeverityNumber } from "@opentelemetry/api-logs";
import {
  recordAuditEvent,
  recordAuthFailure,
  recordAuth,
  recordLoggingFailure,
} from "../src/index.js";
import { installCapturingProvider, type Capture } from "./helpers.js";

let capture: Capture;
beforeEach(() => {
  capture = installCapturingProvider();
});

describe("manual emit helpers", () => {
  it("recordAuthFailure emits a WARN auth_failure with error_type", () => {
    recordAuthFailure({ actor_id: "c9", error_type: "invalid_token", mcp_method: "tools/call" });
    const r = capture.records[0]!;
    expect(r.eventName).toBe("mcp.audit.auth_failure");
    expect(r.severityNumber).toBe(SeverityNumber.WARN);
    expect(r.attributes?.["error.type"]).toBe("invalid_token");
    expect(r.attributes?.["user.id"]).toBe("c9");
  });

  it("recordAuthFailure defaults mcp_method to 'auth'", () => {
    recordAuthFailure({ actor_id: "c", error_type: "denied" });
    expect(capture.records[0]!.attributes?.["mcp.method.name"]).toBe("auth");
  });

  it("recordLoggingFailure emits an ERROR logging_failure (the CMMC 3.3.4 signal)", () => {
    recordLoggingFailure({ actor_id: "system", error_type: "exporter_write_failed" });
    const r = capture.records[0]!;
    expect(r.eventName).toBe("mcp.audit.logging_failure");
    expect(r.severityNumber).toBe(SeverityNumber.ERROR);
  });

  it("recordAuth emits a successful auth event", () => {
    recordAuth({ actor_id: "c", outcome: "success" });
    const r = capture.records[0]!;
    expect(r.eventName).toBe("mcp.audit.auth");
    expect(r.attributes?.["mcp.audit.outcome"]).toBe("success");
  });

  it("recordAuditEvent fills schema_version + timestamp and emits any event type", () => {
    recordAuditEvent({
      event_name: "mcp.audit.config_change",
      outcome: "success",
      mcp_method: "tools/call",
      actor_id: "admin",
      target: "set_flag",
    });
    const r = capture.records[0]!;
    expect(r.eventName).toBe("mcp.audit.config_change");
    expect(r.attributes?.["mcp.audit.schema.version"]).toBe("0.1.0");
    expect(typeof r.timestamp).toBe("number");
  });

  it("routes a schema-invalid event to onError instead of throwing", () => {
    let err: unknown;
    recordAuditEvent(
      { event_name: "mcp.audit.config_change", outcome: "failure", mcp_method: "x", actor_id: "a" },
      { onError: (e) => (err = e) },
    );
    expect(err).toBeInstanceOf(Error);
    expect(capture.records).toHaveLength(0);
  });

  it.each([
    ["recordAuditEvent", (options: Parameters<typeof recordAuditEvent>[1]) =>
      recordAuditEvent({ event_name: "mcp.audit.config_change", outcome: "success", mcp_method: "config", actor_id: "a" }, options)],
    ["recordAuth", (options: Parameters<typeof recordAuditEvent>[1]) =>
      recordAuth({ actor_id: "a", outcome: "success" }, options)],
    ["recordAuthFailure", (options: Parameters<typeof recordAuditEvent>[1]) =>
      recordAuthFailure({ actor_id: "a", error_type: "denied" }, options)],
    ["recordLoggingFailure", (options: Parameters<typeof recordAuditEvent>[1]) =>
      recordLoggingFailure({ actor_id: "a", error_type: "export_failed" }, options)],
  ] as const)("%s swallows a throwing onError after an emit failure", (_name, recordEvent) => {
    const emitError = new Error("logger failed");
    const emit = vi.fn(() => { throw emitError; });
    const onError = vi.fn((_error: unknown) => { throw new Error("callback failed"); });

    expect(() => recordEvent({ logger: { emit, enabled: () => true }, onError })).not.toThrow();
    expect(emit).toHaveBeenCalledTimes(1);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError).toHaveBeenCalledWith(emitError);
  });

  it("preserves legacy inline auth-failure options without emitting them as fields", () => {
    const onError = vi.fn();
    recordAuthFailure({ actor_id: "a", error_type: "denied", correlateTrace: false, onError });
    expect(capture.records).toHaveLength(1);
    expect(capture.records[0]!.eventName).toBe("mcp.audit.auth_failure");
    expect(capture.records[0]!.context).toBeUndefined();
    expect(onError).not.toHaveBeenCalled();
  });

  it("swallows a throwing legacy inline auth-failure onError", () => {
    const onError = vi.fn((_error: unknown) => { throw new Error("callback failed"); });
    expect(() => recordAuthFailure({ actor_id: "", error_type: "denied", onError })).not.toThrow();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0]![0]).toBeInstanceOf(Error);
    expect(capture.records).toHaveLength(0);
  });

  it("lets explicit auth-failure options override legacy inline options", () => {
    const inlineOnError = vi.fn();
    const onError = vi.fn();
    recordAuthFailure(
      { actor_id: "", error_type: "denied", onError: inlineOnError, correlateTrace: false },
      { onError, correlateTrace: true },
    );
    expect(onError).toHaveBeenCalledTimes(1);
    expect(inlineOnError).not.toHaveBeenCalled();
    recordAuthFailure(
      { actor_id: "a", error_type: "denied", correlateTrace: false },
      { correlateTrace: true },
    );
    expect(capture.records).toHaveLength(1);
    expect(capture.records[0]!.context).toBeDefined();
  });

  it.each(["recordAuditEvent", "recordAuth", "recordAuthFailure", "recordLoggingFailure"] as const)(
    "%s guards event construction and a throwing error callback",
    (name) => {
      const buildError = new Error("building failed");
      const onError = vi.fn((_error: unknown) => { throw new Error("callback failed"); });
      const input = {
        actor_id: "a",
        error_type: "denied",
        outcome: "success" as const,
        event_name: "mcp.audit.config_change" as const,
        mcp_method: "config",
        get target(): string { throw buildError; },
      };
      const recordEvent = { recordAuditEvent, recordAuth, recordAuthFailure, recordLoggingFailure }[name];
      expect(() => recordEvent(input, { onError })).not.toThrow();
      expect(onError).toHaveBeenCalledTimes(1);
      expect(onError).toHaveBeenCalledWith(buildError);
      expect(capture.records).toHaveLength(0);
    },
  );
});
