/**
 * Drop-in middleware for an MCP TypeScript SDK `Server`. `withAudit(server)`
 * patches `setRequestHandler` so that, for the security-relevant methods, each
 * handler invocation emits a typed audit event (success on return, failure on
 * throw) before the result propagates. Everything else is passed through
 * untouched; methods outside the audited set are never wrapped.
 *
 * Emission is guarded: a logging error never breaks the wrapped server — it is
 * routed to `options.onError` instead. The SDK is only referenced as a TYPE
 * (erased at build), so this module adds no runtime dependency on the SDK.
 */
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { emitAuditEvent } from "./emit.js";
import { sha256Digest, rawJson } from "./redact.js";
import { SCHEMA_VERSION, type AuditEvent, type AuditEventName } from "./schema.js";

/** MCP JSON-RPC methods the middleware auto-instruments, and their event types. */
const METHOD_EVENT: Record<string, AuditEventName> = {
  initialize: "mcp.audit.initialize",
  "tools/call": "mcp.audit.tool_call",
  "resources/read": "mcp.audit.resource_read",
  "resources/subscribe": "mcp.audit.resource_subscribe",
  "prompts/get": "mcp.audit.prompt_get",
  "sampling/createMessage": "mcp.audit.sampling_create",
  "elicitation/create": "mcp.audit.elicitation_create",
};

export interface AuditMiddlewareOptions {
  /**
   * Resolve the accountable actor id from the handler's `extra` context.
   * Default: `extra.authInfo.clientId`, else "anonymous".
   */
  getActor?: (extra: unknown) => string | undefined;
  /**
   * Produce the privacy-safe params digest. Default: SHA-256 of the params.
   * Return undefined to omit. Ignored when `captureRawParams` is true.
   */
  redactParams?: (method: string, params: unknown) => string | undefined;
  /**
   * DANGER: store the raw params (as JSON) instead of a digest. May write
   * ePHI/CUI/secrets into telemetry. Off by default; your risk to accept.
   */
  captureRawParams?: boolean;
  /** Static transport label for emitted events: "pipe" (stdio) or "tcp" (HTTP/SSE). */
  transport?: "pipe" | "tcp";
  /** Static server address recorded on each event. */
  serverAddress?: string;
  /** Attach active OTel trace context for correlation (default true). */
  correlateTrace?: boolean;
  /** Receives any error thrown while emitting an audit event. */
  onError?: (error: unknown) => void;
}

function defaultActor(extra: unknown): string | undefined {
  const authInfo = (extra as { authInfo?: { clientId?: string } } | undefined)?.authInfo;
  return authInfo?.clientId;
}

function targetFor(method: string, params: unknown): string | undefined {
  const p = params as Record<string, unknown> | undefined;
  switch (method) {
    case "tools/call":
    case "prompts/get":
      return typeof p?.name === "string" ? p.name : undefined;
    case "resources/read":
    case "resources/subscribe":
      return typeof p?.uri === "string" ? p.uri : undefined;
    default:
      return undefined;
  }
}

function protocolFor(method: string, params: unknown): string | undefined {
  if (method !== "initialize") return undefined;
  const v = (params as { protocolVersion?: unknown } | undefined)?.protocolVersion;
  return typeof v === "string" ? v : undefined;
}

function classifyError(error: unknown): string {
  if (error && typeof error === "object") {
    const e = error as { code?: unknown; name?: unknown };
    if (typeof e.code === "number") return `jsonrpc_${e.code}`;
    if (typeof e.name === "string" && e.name.length > 0) return e.name;
  }
  return "error";
}

/** Brand so a server is only patched once, even if withAudit is called twice. */
const PATCHED = Symbol.for("mcp-audit-otel.patched");

/**
 * Wrap an MCP SDK Server so audited request handlers emit audit events. Returns
 * the same server instance (mutated). Call this BEFORE registering any handlers.
 * Handlers registered before this call are NOT audited — including the SDK's own
 * `initialize` handler, which the SDK registers in its constructor. Calling
 * withAudit twice on the same server is a no-op (it will not double-emit).
 */
export function withAudit(server: Server, options: AuditMiddlewareOptions = {}): Server {
  const branded = server as unknown as Record<symbol, boolean>;
  if (branded[PATCHED]) return server;
  branded[PATCHED] = true;

  const getActor = options.getActor ?? defaultActor;
  const redact =
    options.redactParams ??
    ((_method: string, params: unknown) => sha256Digest(params));

  const original = server.setRequestHandler.bind(server) as (
    schema: unknown,
    handler: (request: { method?: string; params?: unknown }, extra: unknown) => unknown,
  ) => void;

  const safeEmit = (event: AuditEvent): void => {
    try {
      emitAuditEvent(event, { correlateTrace: options.correlateTrace });
    } catch (error) {
      options.onError?.(error);
    }
  };

  const patched = (
    schema: unknown,
    handler: (request: { method?: string; params?: unknown }, extra: unknown) => unknown,
  ): void => {
    original(schema, async (request, extra) => {
      const method = request?.method;
      const eventName = method ? METHOD_EVENT[method] : undefined;
      if (!method || !eventName) {
        return handler(request, extra);
      }
      const params = request.params;

      // Build the base event defensively: user-supplied getActor/redactParams
      // are an advertised extension point and may throw. If they do, route the
      // error to onError and run the handler UNAUDITED rather than break it —
      // a logging failure must never take down the wrapped server.
      let base: Omit<AuditEvent, "outcome" | "error_type">;
      try {
        base = {
          schema_version: SCHEMA_VERSION,
          event_name: eventName,
          timestamp: Date.now(),
          mcp_method: method,
          actor_id: getActor(extra) ?? "anonymous",
          target: targetFor(method, params),
          session_id: (extra as { sessionId?: string } | undefined)?.sessionId,
          params_digest: options.captureRawParams ? rawJson(params) : redact(method, params),
          protocol_version: protocolFor(method, params),
          transport: options.transport,
          server_address: options.serverAddress,
        } satisfies Omit<AuditEvent, "outcome" | "error_type">;
      } catch (setupError) {
        options.onError?.(setupError);
        return handler(request, extra);
      }

      try {
        const result = await handler(request, extra);
        safeEmit({ ...base, outcome: "success" });
        return result;
      } catch (error) {
        safeEmit({ ...base, outcome: "failure", error_type: classifyError(error) });
        throw error;
      }
    });
  };

  (server as unknown as { setRequestHandler: typeof patched }).setRequestHandler = patched;
  return server;
}

/**
 * Manually record an authentication/authorization failure (the middleware only
 * sees handler-level throws; transport-level auth rejections happen before a
 * handler runs, so emit those here). Fills schema_version/timestamp/event_name.
 */
export function recordAuthFailure(input: {
  actor_id: string;
  error_type: string;
  mcp_method?: string;
  session_id?: string;
  server_address?: string;
  transport?: "pipe" | "tcp";
  correlateTrace?: boolean;
  onError?: (error: unknown) => void;
}): void {
  const event: AuditEvent = {
    schema_version: SCHEMA_VERSION,
    event_name: "mcp.audit.auth_failure",
    timestamp: Date.now(),
    outcome: "failure",
    mcp_method: input.mcp_method ?? "auth",
    actor_id: input.actor_id,
    error_type: input.error_type,
    session_id: input.session_id,
    server_address: input.server_address,
    transport: input.transport,
  };
  try {
    emitAuditEvent(event, { correlateTrace: input.correlateTrace });
  } catch (error) {
    input.onError?.(error);
  }
}
