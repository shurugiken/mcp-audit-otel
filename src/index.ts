/**
 * mcp-audit-otel — vendor-neutral MCP audit-event schema + OpenTelemetry emitter
 * + middleware mapping each Model Context Protocol call to SOC 2 / HIPAA /
 * CMMC-NIST 800-171 / DORA controls.
 *
 * Importing this entry loads the OTel emitter, which needs the peer deps
 * `@opentelemetry/api` and `@opentelemetry/api-logs`. Two OTel-free subpaths
 * exist for consumers that do not emit: `mcp-audit-otel/schema` (the event types
 * + zod validators) and `mcp-audit-otel/catalog` (the control catalog). Neither
 * loads the OpenTelemetry packages.
 */
export * from "./schema.js";
export * from "./emit.js";
export * from "./middleware.js";
export * from "./record.js";
export * from "./catalog.js";
export * from "./report.js";
export * from "./redact.js";
export * as attributes from "./attributes.js";
