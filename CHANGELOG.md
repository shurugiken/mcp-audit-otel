# Changelog

All notable changes to `mcp-audit-otel` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file is also where OpenTelemetry semantic-convention attribute renames are
recorded: the package pins `mcp.*` / `gen_ai.*` attribute strings (which are still
at Development stability upstream) and surfaces any key change here.

## [0.1.0] - 2026-06-21

### Added

- Vendor-neutral MCP audit-event **schema** (`mcp-audit-otel/schema`): a 13-event
  taxonomy, a typed `AuditEvent`, and zod validators (`validateAuditEvent`,
  `safeValidateAuditEvent`) — importable without OpenTelemetry.
- **OpenTelemetry emitter** (`emitAuditEvent`, `buildAuditAttributes`,
  `captureTraceContext`): emits each event as a Log Record (Event), correlated to
  the active span via the attached context. Reuses existing semantic conventions
  (`user.*`, `rpc.*`, `gen_ai.*`, `network.*`, `server.*`, `error.type`, `code.*`)
  and namespaces the rest under `mcp.audit.*`.
- Drop-in **middleware** (`withAudit`) for the MCP TypeScript SDK that
  auto-instruments tools/call, resources/read, resources/subscribe, prompts/get,
  sampling/createMessage, and elicitation/create. Params are SHA-256 hashed by
  default; raw capture is explicit opt-in.
- **Manual emit helpers** (`recordAuditEvent`, `recordAuthFailure`, `recordAuth`,
  `recordLoggingFailure`) for events the middleware does not auto-instrument.
- **Control catalog** (`mcp-audit-otel/catalog` + `catalog.json`): 35 controls
  across SOC 2 (8), HIPAA (6), CMMC/NIST 800-171 Rev. 2 (14), and DORA (7), each
  with a `records` / `evidences` / `feeds` honesty flag and an authoritative
  source URL.
- **CLI**: `validate`, `report` (control-coverage report), and `catalog`.

[0.1.0]: https://github.com/shurugiken/mcp-audit-otel/releases/tag/v0.1.0
