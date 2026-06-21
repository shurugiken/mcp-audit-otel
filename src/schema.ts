/**
 * The mcp-audit-otel event schema — the vendor-neutral, versioned definition of
 * what one MCP security-audit event looks like. This is the core artifact: a
 * stable shape that downstream tooling (OTel emitters, SIEM pipelines, the
 * coverage CLI, auditors) can rely on independent of any backend.
 */
import { z } from "zod";

/**
 * Version of THIS event schema (not the package version, though they move
 * together during 0.x). Pin it in stored events so a reader can interpret the
 * field set even after the schema evolves.
 */
export const SCHEMA_VERSION = "0.1.0";

/**
 * The canonical audit-event taxonomy. `event_name` MUST be one of these — it is
 * emitted as the OTel LogRecord EventName, which must be a low-cardinality
 * static identifier (no dynamic values; per-event identifiers live in `target`).
 */
export const AUDIT_EVENT_NAMES = [
  "mcp.audit.initialize",
  "mcp.audit.tool_call",
  "mcp.audit.resource_read",
  "mcp.audit.resource_subscribe",
  "mcp.audit.prompt_get",
  "mcp.audit.sampling_create",
  "mcp.audit.elicitation_create",
  "mcp.audit.roots_change",
  "mcp.audit.auth",
  "mcp.audit.auth_failure",
  "mcp.audit.enumerate",
  "mcp.audit.config_change",
  "mcp.audit.logging_failure",
] as const;

export type AuditEventName = (typeof AUDIT_EVENT_NAMES)[number];

export const auditEventNameSchema = z.enum(AUDIT_EVENT_NAMES);

const traceIdSchema = z
  .string()
  .regex(/^[0-9a-f]{32}$/, "trace_id must be 32 lowercase hex characters");
const spanIdSchema = z
  .string()
  .regex(/^[0-9a-f]{16}$/, "span_id must be 16 lowercase hex characters");

/**
 * The audit event. Six required fields establish accountability (who/what/
 * when/outcome); the rest add context. Unknown keys are rejected so a malformed
 * event is loud rather than silently mis-shaped.
 */
export const auditEventSchema = z
  .object({
    /** Version of this event schema, e.g. "0.1.0". */
    schema_version: z.string().min(1),
    /** Canonical event type from the taxonomy. */
    event_name: auditEventNameSchema,
    /** Point-in-time of the occurrence, UTC epoch milliseconds. */
    timestamp: z.number().int().positive(),
    /** Did the operation succeed? */
    outcome: z.enum(["success", "failure"]),
    /** The MCP JSON-RPC method invoked, e.g. "tools/call". */
    mcp_method: z.string().min(1),
    /** Authenticated principal accountable for the event (the "who"). */
    actor_id: z.string().min(1),
    /** Roles held by the actor at event time. */
    actor_roles: z.array(z.string()).optional(),
    /** Asset acted upon: tool name, resource URI, or prompt name. */
    target: z.string().optional(),
    /** MCP session identifier; correlates events within one session. */
    session_id: z.string().optional(),
    /** Privacy-safe summary/hash of input params — NOT raw arguments. */
    params_digest: z.string().optional(),
    /** Error class on failure. Required iff outcome === "failure". */
    error_type: z.string().min(1).optional(),
    /** MCP protocol version negotiated (most relevant on initialize). */
    protocol_version: z.string().optional(),
    /** stdio ("pipe") vs HTTP/SSE ("tcp"). */
    transport: z.enum(["pipe", "tcp"]).optional(),
    /** Hostname/IP of the MCP server. */
    server_address: z.string().optional(),
    /** Active W3C trace id, for trace<->audit correlation. */
    trace_id: traceIdSchema.optional(),
    /** Active span id. */
    span_id: spanIdSchema.optional(),
    /** Fully-qualified handler name, for forensic code correlation. */
    code_function: z.string().optional(),
  })
  .strict()
  .superRefine((event, ctx) => {
    // error_type MUST be present iff the outcome is a failure.
    if (event.outcome === "failure" && !event.error_type) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["error_type"],
        message: "error_type is required when outcome is 'failure'",
      });
    }
    if (event.outcome === "success" && event.error_type !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["error_type"],
        message: "error_type must be absent when outcome is 'success'",
      });
    }
  });

export type AuditEvent = z.infer<typeof auditEventSchema>;

/** Parse and validate an unknown value as an AuditEvent; throws on invalid. */
export function validateAuditEvent(input: unknown): AuditEvent {
  return auditEventSchema.parse(input);
}

/** Non-throwing variant returning a zod SafeParseReturnType. */
export function safeValidateAuditEvent(input: unknown) {
  return auditEventSchema.safeParse(input);
}
