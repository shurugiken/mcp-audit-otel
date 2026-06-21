/**
 * OpenTelemetry attribute keys used when an MCP audit event is emitted as a Log
 * Record.
 *
 * These string literals are hardcoded ON PURPOSE rather than imported from
 * `@opentelemetry/semantic-conventions`. The MCP (`mcp.*`) and GenAI
 * (`gen_ai.*`) conventions are still at "Development" stability and the `mcp.*`
 * constants in the core semconv package are marked Deprecated (they are being
 * moved to the genai-semconv repo). Importing them would couple this package to
 * a fast-moving constant set and break consumers on a rename. Hardcoding lets us
 * pin a known-good name and manage renames through this package's own changelog.
 *
 * Semconv reference pin: opentelemetry semantic-conventions 1.x +
 * genai-semconv as of 2026-06. Reuse stable keys where they exist
 * (`user.*`, `rpc.*`, `network.*`, `server.*`, `error.type`, `code.*`); anything
 * with no standard home is namespaced under `mcp.audit.*` to avoid collisions.
 */

// Identity (user.* registry — Development stability)
export const ATTR_USER_ID = "user.id";
export const ATTR_USER_ROLES = "user.roles";

// MCP-specific (Development stability, genai-semconv)
export const ATTR_MCP_METHOD_NAME = "mcp.method.name";
export const ATTR_MCP_SESSION_ID = "mcp.session.id";
export const ATTR_MCP_PROTOCOL_VERSION = "mcp.protocol.version";
export const ATTR_MCP_RESOURCE_URI = "mcp.resource.uri";
export const ATTR_MCP_PROMPT_NAME = "mcp.prompt.name";

// GenAI (Development stability)
export const ATTR_GENAI_SYSTEM = "gen_ai.system";
export const ATTR_GENAI_TOOL_NAME = "gen_ai.tool.name";

// RPC (Release Candidate stability) — MCP rides JSON-RPC 2.0
export const ATTR_RPC_SYSTEM = "rpc.system";
export const ATTR_RPC_METHOD = "rpc.method";

// Network / server (Stable)
export const ATTR_NETWORK_TRANSPORT = "network.transport";
export const ATTR_SERVER_ADDRESS = "server.address";

// Error (Stable)
export const ATTR_ERROR_TYPE = "error.type";

// Code (Stable as of semconv 1.33)
export const ATTR_CODE_FUNCTION = "code.function.name";

// General session (Stable)
export const ATTR_SESSION_ID = "session.id";

// This package's own namespace — fields with no standard semconv home.
export const ATTR_AUDIT_SCHEMA_VERSION = "mcp.audit.schema.version";
export const ATTR_AUDIT_PARAMS_DIGEST = "mcp.audit.params.digest";
export const ATTR_AUDIT_OUTCOME = "mcp.audit.outcome";
export const ATTR_AUDIT_TARGET = "mcp.audit.target";

// Constant attribute values.
export const VALUE_RPC_SYSTEM_JSONRPC = "jsonrpc";
export const VALUE_GENAI_SYSTEM_MCP = "mcp";
