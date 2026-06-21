#!/usr/bin/env node
/**
 * mcp-audit-otel CLI. Two jobs over a captured audit log (JSONL, one event per
 * line, or a single JSON array):
 *   validate <file>   schema-check every event; non-zero exit if any is invalid.
 *   report   <file>   render a control-coverage report (markdown or json).
 * Plus `catalog` to dump the control catalog. The CLI needs only the schema and
 * catalog — no OpenTelemetry or MCP SDK install required.
 */
import { readFileSync } from "node:fs";
import { safeValidateAuditEvent, type AuditEvent } from "./schema.js";
import { getCatalogDocument } from "./catalog.js";
import { computeCoverage, renderReportMarkdown, renderReportJson } from "./report.js";

const VERSION = "0.1.0";

const USAGE = `mcp-audit-otel v${VERSION}

Usage:
  mcp-audit-otel validate <file> [--format text|json]
  mcp-audit-otel report   <file> [--format md|json]
  mcp-audit-otel catalog          [--format md|json]
  mcp-audit-otel --help | --version

Input: a JSONL file (one audit event per line) or a single JSON array of events.

Exit codes: 0 ok · 1 validation findings · 2 usage/IO error`;

interface ParsedLine {
  line: number;
  message: string;
}

interface ParseResult {
  events: AuditEvent[];
  errors: ParsedLine[];
}

function readEvents(path: string): ParseResult {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    fail(`cannot read '${path}': ${message}`);
  }

  const events: AuditEvent[] = [];
  const errors: ParsedLine[] = [];
  const trimmed = text.trim();

  // Single JSON array form.
  if (trimmed.startsWith("[")) {
    let arr: unknown;
    try {
      arr = JSON.parse(trimmed);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      fail(`'${path}' is not valid JSON: ${message}`);
    }
    if (!Array.isArray(arr)) fail(`'${path}' must be a JSON array of events`);
    (arr as unknown[]).forEach((item, i) => {
      const result = safeValidateAuditEvent(item);
      if (result.success) events.push(result.data);
      else errors.push({ line: i + 1, message: formatZodError(result.error) });
    });
    return { events, errors };
  }

  // JSONL form.
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (line.length === 0) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      errors.push({ line: i + 1, message: "not valid JSON" });
      return;
    }
    const result = safeValidateAuditEvent(parsed);
    if (result.success) events.push(result.data);
    else errors.push({ line: i + 1, message: formatZodError(result.error) });
  });
  return { events, errors };
}

function formatZodError(error: { issues: { path: (string | number)[]; message: string }[] }): string {
  return error.issues
    .map((issue) => {
      const path = issue.path.join(".");
      return path ? `${path}: ${issue.message}` : issue.message;
    })
    .join("; ");
}

function getFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

function fail(message: string): never {
  process.stderr.write(`mcp-audit-otel: ${message}\n`);
  process.exit(2);
}

function cmdValidate(args: string[]): number {
  const file = args.find((a) => !a.startsWith("-"));
  if (!file) fail("validate requires a <file> argument");
  const format = getFlag(args, "--format") ?? "text";
  const { events, errors } = readEvents(file);

  if (format === "json") {
    process.stdout.write(
      JSON.stringify(
        { file, total: events.length + errors.length, valid: events.length, invalid: errors.length, errors },
        null,
        2,
      ) + "\n",
    );
  } else {
    if (errors.length === 0) {
      process.stdout.write(`OK: ${events.length} event(s) valid\n`);
    } else {
      for (const e of errors) process.stdout.write(`line ${e.line}: ${e.message}\n`);
      process.stdout.write(`\n${errors.length} invalid, ${events.length} valid\n`);
    }
  }
  return errors.length > 0 ? 1 : 0;
}

function cmdReport(args: string[]): number {
  const file = args.find((a) => !a.startsWith("-"));
  if (!file) fail("report requires a <file> argument");
  const format = getFlag(args, "--format") ?? "md";
  const { events, errors } = readEvents(file);
  if (errors.length > 0) {
    process.stderr.write(`mcp-audit-otel: skipped ${errors.length} invalid event(s); reporting on ${events.length} valid\n`);
  }
  const report = computeCoverage(events);
  if (format === "json") {
    process.stdout.write(renderReportJson(report) + "\n");
  } else {
    process.stdout.write(renderReportMarkdown(report) + "\n");
  }
  return 0;
}

function cmdCatalog(args: string[]): number {
  const format = getFlag(args, "--format") ?? "md";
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

function main(argv: string[]): number {
  const args = argv.slice(2);
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
    process.stdout.write(USAGE + "\n");
    return args.length === 0 ? 2 : 0;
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
}

process.exit(main(process.argv));
