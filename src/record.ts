/**
 * Hand-emit helpers for the audit events the middleware does not auto-instrument
 * (auth, config_change, enumerate, roots_change, logging_failure) and for the
 * failure signals. Each fills schema_version + timestamp, validates, and emits,
 * guarding so a logging error never propagates to the caller.
 *
 * The middleware (`withAudit`) covers tools/call, resources/read,
 * resources/subscribe, prompts/get, sampling/createMessage, and
 * elicitation/create automatically; use these helpers for everything else.
 */
import { emitAuditEvent, type EmitOptions } from "./emit.js";
import { SCHEMA_VERSION, type AuditEvent } from "./schema.js";

/** An AuditEvent minus the always-derived fields; timestamp defaults to now. */
export type AuditEventInput = Omit<AuditEvent, "schema_version" | "timestamp"> & {
  timestamp?: number;
};

export interface RecordOptions extends EmitOptions {
  /** Receives building/emitting errors; callback throws are also swallowed. */
  onError?: (error: unknown) => void;
}

/**
 * Build (fill schema_version + timestamp), validate, and emit any audit event.
 * The general manual-emit entry point for event types the middleware does not
 * auto-instrument (config_change, enumerate, roots_change, auth, logging_failure).
 */
export function recordAuditEvent(input: AuditEventInput, options: RecordOptions = {}): void {
  const { timestamp, ...rest } = input;
  const event = {
    schema_version: SCHEMA_VERSION,
    timestamp: timestamp ?? Date.now(),
    ...rest,
  } as AuditEvent;
  try {
    emitAuditEvent(event, options);
  } catch (error) {
    try {
      options.onError?.(error);
    } catch {
      // Error reporting must not propagate callback failures.
    }
  }
}

/**
 * Record an authentication/authorization FAILURE. The middleware only sees
 * handler-level throws; transport-level auth rejections happen before a handler
 * runs, so emit those here. `mcp_method` defaults to "auth".
 */
export function recordAuthFailure(
  input: Omit<AuditEventInput, "event_name" | "outcome" | "mcp_method"> & {
    error_type: string;
    mcp_method?: string;
  },
  options: RecordOptions = {},
): void {
  const { mcp_method, ...rest } = input;
  recordAuditEvent(
    { ...rest, mcp_method: mcp_method ?? "auth", event_name: "mcp.audit.auth_failure", outcome: "failure" },
    options,
  );
}

/** Record a successful authentication / session-establishment event. */
export function recordAuth(
  input: Omit<AuditEventInput, "event_name" | "mcp_method"> & { mcp_method?: string },
  options: RecordOptions = {},
): void {
  const { mcp_method, ...rest } = input;
  recordAuditEvent({ ...rest, mcp_method: mcp_method ?? "auth", event_name: "mcp.audit.auth" }, options);
}

/**
 * Record a failure of the audit-logging pipeline itself — the signal source for
 * CMMC 3.3.4 ("alert on audit logging process failure") and DORA RTS Art.12.
 * `mcp_method` defaults to "logging".
 */
export function recordLoggingFailure(
  input: Omit<AuditEventInput, "event_name" | "outcome" | "mcp_method"> & {
    error_type: string;
    mcp_method?: string;
  },
  options: RecordOptions = {},
): void {
  const { mcp_method, ...rest } = input;
  recordAuditEvent(
    { ...rest, mcp_method: mcp_method ?? "logging", event_name: "mcp.audit.logging_failure", outcome: "failure" },
    options,
  );
}
