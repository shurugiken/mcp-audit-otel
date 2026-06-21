/**
 * OpenTelemetry emission. An audit event is emitted as a LogRecord-formatted-as-
 * Event via the OTel Logs API — NOT as a Span. Audit records must be durable and
 * complete: spans can be dropped by a head-based sampler, which would silently
 * lose audit evidence. We instead emit a Log Record and correlate it to the
 * active span by attaching the active Context (the SDK derives TraceId/SpanId
 * from it) so the record references the trace without living inside it.
 *
 * This module touches only `@opentelemetry/api` and `@opentelemetry/api-logs`
 * (peer deps). If no SDK LoggerProvider is registered, the global logger is a
 * no-op and emission is a safe, silent no-op.
 */
import { context, trace, TraceFlags } from "@opentelemetry/api";
import {
  logs,
  SeverityNumber,
  type LogAttributes,
  type LogRecord,
  type Logger,
} from "@opentelemetry/api-logs";
import {
  SCHEMA_VERSION,
  validateAuditEvent,
  type AuditEvent,
  type AuditEventName,
} from "./schema.js";
import * as A from "./attributes.js";

const LIB_NAME = "mcp-audit-otel";
const SCHEMA_URL = `https://github.com/shurugiken/mcp-audit-otel/tree/v${SCHEMA_VERSION}#schema`;

let cachedLogger: Logger | undefined;

/** The shared audit Logger, created lazily from the global LoggerProvider. */
export function getAuditLogger(): Logger {
  if (!cachedLogger) {
    cachedLogger = logs.getLogger(LIB_NAME, SCHEMA_VERSION, { schemaUrl: SCHEMA_URL });
  }
  return cachedLogger;
}

/** Drop the cached logger (e.g. after registering a provider in tests). */
export function resetAuditLogger(): void {
  cachedLogger = undefined;
}

/** Which OTel attribute carries `target` depends on the event type. */
function targetAttributeKey(eventName: AuditEventName): string {
  switch (eventName) {
    case "mcp.audit.tool_call":
    case "mcp.audit.sampling_create":
      return A.ATTR_GENAI_TOOL_NAME;
    case "mcp.audit.resource_read":
    case "mcp.audit.resource_subscribe":
    case "mcp.audit.roots_change":
      return A.ATTR_MCP_RESOURCE_URI;
    case "mcp.audit.prompt_get":
      return A.ATTR_MCP_PROMPT_NAME;
    default:
      return A.ATTR_AUDIT_TARGET;
  }
}

function severityFor(event: AuditEvent): { number: SeverityNumber; text: string } {
  // A logging failure is always an alert-grade problem, regardless of outcome.
  if (event.event_name === "mcp.audit.logging_failure") {
    return { number: SeverityNumber.ERROR, text: "ERROR" };
  }
  // An auth failure is a monitored WARN-grade signal (expected, not exceptional).
  if (event.event_name === "mcp.audit.auth_failure") {
    return { number: SeverityNumber.WARN, text: "WARN" };
  }
  if (event.outcome === "failure") {
    return { number: SeverityNumber.ERROR, text: "ERROR" };
  }
  return { number: SeverityNumber.INFO, text: "INFO" };
}

/** Map a validated AuditEvent to OTel log attributes, reusing semconv keys. */
export function buildAuditAttributes(event: AuditEvent): LogAttributes {
  const attrs: LogAttributes = {
    [A.ATTR_AUDIT_SCHEMA_VERSION]: event.schema_version,
    [A.ATTR_AUDIT_OUTCOME]: event.outcome,
    [A.ATTR_MCP_METHOD_NAME]: event.mcp_method,
    [A.ATTR_RPC_METHOD]: event.mcp_method,
    [A.ATTR_RPC_SYSTEM]: A.VALUE_RPC_SYSTEM_JSONRPC,
    [A.ATTR_GENAI_SYSTEM]: A.VALUE_GENAI_SYSTEM_MCP,
    [A.ATTR_USER_ID]: event.actor_id,
  };
  if (event.actor_roles) attrs[A.ATTR_USER_ROLES] = event.actor_roles;
  if (event.target !== undefined) attrs[targetAttributeKey(event.event_name)] = event.target;
  if (event.session_id !== undefined) {
    attrs[A.ATTR_MCP_SESSION_ID] = event.session_id;
    attrs[A.ATTR_SESSION_ID] = event.session_id;
  }
  if (event.params_digest !== undefined) attrs[A.ATTR_AUDIT_PARAMS_DIGEST] = event.params_digest;
  if (event.error_type !== undefined) attrs[A.ATTR_ERROR_TYPE] = event.error_type;
  if (event.protocol_version !== undefined) attrs[A.ATTR_MCP_PROTOCOL_VERSION] = event.protocol_version;
  if (event.transport !== undefined) attrs[A.ATTR_NETWORK_TRANSPORT] = event.transport;
  if (event.server_address !== undefined) attrs[A.ATTR_SERVER_ADDRESS] = event.server_address;
  if (event.code_function !== undefined) attrs[A.ATTR_CODE_FUNCTION] = event.code_function;
  return attrs;
}

export interface EmitOptions {
  /** Use a specific Logger instead of the shared one. */
  logger?: Logger;
  /**
   * Attach the active OTel context so the record correlates to the current span.
   * Default true. The SDK reads TraceId/SpanId from the attached context.
   */
  correlateTrace?: boolean;
}

/**
 * Validate and emit an audit event as an OTel Log Record. Throws if the event
 * fails schema validation — a compliance tool must not silently drop a malformed
 * audit record. (The bundled middleware guards this call so a logging error
 * never breaks the wrapped server.)
 */
export function emitAuditEvent(event: AuditEvent, options: EmitOptions = {}): void {
  const valid = validateAuditEvent(event);
  const logger = options.logger ?? getAuditLogger();
  const severity = severityFor(valid);
  const record: LogRecord = {
    timestamp: valid.timestamp,
    eventName: valid.event_name,
    severityNumber: severity.number,
    severityText: severity.text,
    attributes: buildAuditAttributes(valid),
  };
  if (options.correlateTrace ?? true) {
    if (valid.trace_id && valid.span_id) {
      // A serialized event carries its own ids — rebuild a span context so the
      // record re-correlates even with no live span active (e.g. replayed logs).
      record.context = trace.setSpanContext(context.active(), {
        traceId: valid.trace_id,
        spanId: valid.span_id,
        traceFlags: TraceFlags.SAMPLED,
        isRemote: true,
      });
    } else {
      record.context = context.active();
    }
  }
  logger.emit(record);
}

/**
 * Read the active span's trace/span ids, for callers building AuditEvent objects
 * by hand (e.g. to serialize). Returns {} when there is no active span.
 */
export function captureTraceContext(): { trace_id?: string; span_id?: string } {
  const span = trace.getSpan(context.active());
  const sc = span?.spanContext();
  if (sc && sc.traceId && sc.spanId && trace.isSpanContextValid(sc)) {
    return { trace_id: sc.traceId, span_id: sc.spanId };
  }
  return {};
}
