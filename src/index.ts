/**
 * mcp-audit-otel — vendor-neutral MCP audit-event schema + OpenTelemetry emitter
 * + middleware mapping each Model Context Protocol call to SOC 2 / HIPAA /
 * CMMC-NIST 800-171 / DORA controls.
 *
 * Importing this entry loads the OTel emitter, which needs the peer deps
 * `@opentelemetry/api` and `@opentelemetry/api-logs`. The schema + control
 * catalog do not depend on OpenTelemetry — import them from
 * `mcp-audit-otel/catalog`, which never loads the OTel packages.
 */
export * from "./schema.js";
export * from "./emit.js";
export * from "./middleware.js";
export * from "./catalog.js";
export * from "./report.js";
export * from "./redact.js";
export * as attributes from "./attributes.js";
