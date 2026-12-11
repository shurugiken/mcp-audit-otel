#!/usr/bin/env node
/**
 * mcp-audit-otel CLI. Two jobs over a captured audit log (JSONL, one event per
 * line, or a single JSON array):
 *   validate <file>   schema-check every event; non-zero exit if any is invalid.
 *   report   <file>   render a control-coverage report (markdown or json).
 * Plus `catalog` to dump the control catalog. The CLI needs only the schema and
 * catalog — no OpenTelemetry or MCP SDK install required.
 *
 * `main()` is exported and returns an exit code (it does not call process.exit),
 * so it is unit-testable; the process.exit wrapper runs only when invoked as a bin.
 */
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { safeValidateAuditEvent, type AuditEvent } from "./schema.js";
import { getCatalogDocument } from "./catalog.js";
import { computeCoverage, renderReportMarkdown, renderReportJson } from "./report.js";

export const VERSION = "0.1.0";

const USAGE = `mcp-audit-otel v${VERSION}

Usage:
  mcp-audit-otel validate <file> [--format text|json]
  mcp-audit-otel report   <file> [--format md|json]
  mcp-audit-otel catalog          [--format md|json]
  mcp-audit-otel --help | --version

Input: a JSONL file (one audit event per line) or a single JSON array of events.

Exit codes: 0 ok · 1 validation findings · 2 usage/IO error`;

/** Thrown for usage/IO problems; main() converts it to an exit code (testable). */
class CliExit extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

interface Finding {
  position: number;
  kind: "line" | "item";
  message: string;
}

interface ParseResult {
  events: AuditEvent[];
  errors: Finding[];
}

function formatZodError(error: {
  issues: { path: (string | number)[]; message: string }[];
}): string {
  return error.issues
    .map((issue) => {
      const path = issue.path.join(".");
      return path ? `${path}: ${issue.message}` : issue.message;
    })
    .join("; ");
}

function readEvents(path: string): ParseResult {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new CliExit(2, `cannot read '${path}': ${error instanceof Error ? error.message : String(error)}`);
  }

  const events: AuditEvent[] = [];
  const errors: Finding[] = [];
  const trimmed = text.trim();

  // Single JSON array form (errors carry the array index, not a line number).
  if (trimmed.startsWith("[")) {
    let arr: unknown;
    try {
      arr = JSON.parse(trimmed);
    } catch (error) {
      throw new CliExit(2, `'${path}' is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!Array.isArray(arr)) throw new CliExit(2, `'${path}' must be a JSON array of events`);
    (arr as unknown[]).forEach((item, i) => {
      const result = safeValidateAuditEvent(item);
      if (result.success) events.push(result.data);
      else errors.push({ position: i + 1, kind: "item", message: formatZodError(result.error) });
    });
    return { events, errors };
  }

  // JSONL form (true line numbers).
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (line.length === 0) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      errors.push({ position: i + 1, kind: "line", message: "not valid JSON" });
      return;
    }
    const result = safeValidateAuditEvent(parsed);
    if (result.success) events.push(result.data);
    else errors.push({ position: i + 1, kind: "line", message: formatZodError(result.error) });
  });
  return { events, errors };
}

const VALUE_FLAGS = new Set(["--format"]);

/** Split args into positionals and flags, consuming the value after --format. */
function parseArgs(args: string[]): { positionals: string[]; flags: Record<string, string> } {
  const positionals: string[] = [];
  const flags: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith("--")) {
      const key = a.slice(2);
      if (VALUE_FLAGS.has(a)) {
        flags[key] = args[i + 1] ?? "";
        i++;
      } else {
        flags[key] = "true";
      }
    } else if (a.startsWith("-")) {
      flags[a.slice(1)] = "true";
    } else {
      positionals.push(a);
    }
  }
  return { positionals, flags };
}

function requireFormat(value: string | undefined, allowed: string[], fallback: string): string {
  const format = value === undefined ? fallback : value;
  if (!allowed.includes(format)) {
    throw new CliExit(2, `invalid --format '${format}' (allowed: ${allowed.join(", ")})`);
  }
  return format;
}

function cmdValidate(args: string[]): number {
  const { positionals, flags } = parseArgs(args);
  const file = positionals[0];
  if (!file) throw new CliExit(2, "validate requires a <file> argument");
  const format = requireFormat(flags.format, ["text", "json"], "text");
  const { events, errors } = readEvents(file);

  if (format === "json") {
    process.stdout.write(
      JSON.stringify(
        { file, total: events.length + errors.length, valid: events.length, invalid: errors.length, errors },
        null,
        2,
      ) + "\n",
    );
  } else if (errors.length === 0) {
    process.stdout.write(`OK: ${events.length} event(s) valid\n`);
  } else {
    for (const e of errors) process.stdout.write(`${e.kind} ${e.position}: ${e.message}\n`);
    process.stdout.write(`\n${errors.length} invalid, ${events.length} valid\n`);
  }
  return errors.length > 0 ? 1 : 0;
}

function cmdReport(args: string[]): number {
  const { positionals, flags } = parseArgs(args);
  const file = positionals[0];
  if (!file) throw new CliExit(2, "report requires a <file> argument");
  const format = requireFormat(flags.format, ["md", "json"], "md");
  const { events, errors } = readEvents(file);
  if (errors.length > 0) {
    process.stderr.write(
      `mcp-audit-otel: skipped ${errors.length} invalid event(s); reporting on ${events.length} valid\n`,
    );
  }
  const report = computeCoverage(events);
  process.stdout.write((format === "json" ? renderReportJson(report) : renderReportMarkdown(report)) + "\n");
  return 0;
}

function cmdCatalog(args: string[]): number {
  const { flags } = parseArgs(args);
  const format = requireFormat(flags.format, ["md", "json"], "md");
  const doc = getCatalogDocument();
  if (format === "json") {
    process.stdout.write(JSON.stringify(doc, null, 2) + "\n");
    return 0;
  }
  const lines: string[] = [`# mcp-audit-otel control catalog v${doc.version}`, ""];
  for (const fw of doc.frameworks) {
    lines.push(`## ${fw} (${doc.counts[fw]})`, "");
    lines.push("| Control | Title | Basis | Confidence |");
    lines.push("| --- | --- | --- | --- |");
    for (const c of doc.controls.filter((c) => c.framework === fw)) {
      lines.push(`| ${c.id} | ${c.title} | ${c.basis} | ${c.confidence} |`);
    }
    lines.push("");
  }
  process.stdout.write(lines.join("\n") + "\n");
  return 0;
}

/** Parse argv and run a command. Returns the exit code; never calls process.exit. */
export function main(argv: string[]): number {
  const args = argv.slice(2);
  try {
    if (args.length === 0) {
      process.stdout.write(USAGE + "\n");
      return 2;
    }
    if (args[0] === "--help" || args[0] === "-h") {
      process.stdout.write(USAGE + "\n");
      return 0;
    }
    if (args[0] === "--version" || args[0] === "-v") {
      process.stdout.write(VERSION + "\n");
      return 0;
    }
    const [command, ...rest] = args;
    switch (command) {
      case "validate":
        return cmdValidate(rest);
      case "report":
        return cmdReport(rest);
      case "catalog":
        return cmdCatalog(rest);
      default:
        process.stderr.write(`mcp-audit-otel: unknown command '${command}'\n\n${USAGE}\n`);
        return 2;
    }
  } catch (error) {
    if (error instanceof CliExit) {
      process.stderr.write(`mcp-audit-otel: ${error.message}\n`);
      return error.code;
    }
    throw error;
  }
}

// Resolve links too: npm's POSIX bin entry is normally a symlink.
function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(entry);
  } catch {
    return false;
  }
}

// Run only when invoked directly as the bin (not when imported by tests).
if (isDirectExecution()) {
  process.exit(main(process.argv));
}
