import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { writeFileSync, rmSync } from "node:fs";
import { main } from "../src/cli.js";

const here = dirname(fileURLToPath(import.meta.url));
const good = resolve(here, "fixtures/audit-good.jsonl");
const bad = resolve(here, "fixtures/audit-bad.jsonl");

let out: string[];
let err: string[];
let outSpy: ReturnType<typeof vi.spyOn>;
let errSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  out = [];
  err = [];
  outSpy = vi.spyOn(process.stdout, "write").mockImplementation((s: unknown) => {
    out.push(String(s));
    return true;
  });
  errSpy = vi.spyOn(process.stderr, "write").mockImplementation((s: unknown) => {
    err.push(String(s));
    return true;
  });
});
afterEach(() => {
  outSpy.mockRestore();
  errSpy.mockRestore();
});

const run = (...args: string[]) => main(["node", "cli.js", ...args]);

describe("cli main()", () => {
  it("validate on a good log exits 0", () => {
    expect(run("validate", good)).toBe(0);
    expect(out.join("")).toContain("valid");
  });

  it("validate on a bad log exits 1 and lists line findings", () => {
    expect(run("validate", bad)).toBe(1);
    expect(out.join("")).toMatch(/line \d+:/);
  });

  it("validate --format json BEFORE the file still finds the file (arg-parse fix)", () => {
    expect(run("validate", "--format", "json", good)).toBe(0);
    expect(JSON.parse(out.join("")).valid).toBeGreaterThan(0);
  });

  it("validate --format json with NO file exits 2 (not a misread of 'json')", () => {
    expect(run("validate", "--format", "json")).toBe(2);
    expect(err.join("")).toContain("requires a <file>");
  });

  it("rejects an invalid --format value", () => {
    expect(run("report", good, "--format", "xml")).toBe(2);
    expect(err.join("")).toContain("invalid --format");
  });

  it("missing file exits 2 with a clear message", () => {
    expect(run("validate", resolve(here, "does-not-exist.jsonl"))).toBe(2);
    expect(err.join("")).toContain("cannot read");
  });

  it("report exits 0 and renders the honesty boundary", () => {
    expect(run("report", good)).toBe(0);
    expect(out.join("")).toContain("not a compliance attestation");
  });

  it("report skips invalid events with a stderr note", () => {
    expect(run("report", bad)).toBe(0);
    expect(err.join("")).toContain("skipped");
  });

  it("catalog --format json emits all 35 controls", () => {
    expect(run("catalog", "--format", "json")).toBe(0);
    expect(JSON.parse(out.join("")).controls).toHaveLength(35);
  });

  it("validates a single JSON-array file and labels errors 'item N'", () => {
    const arrayFile = resolve(tmpdir(), "mcp-audit-otel-array.test.json");
    writeFileSync(arrayFile, JSON.stringify([{ bogus: true }], null, 2));
    try {
      expect(run("validate", arrayFile)).toBe(1);
      expect(out.join("")).toMatch(/item 1:/);
    } finally {
      rmSync(arrayFile, { force: true });
    }
  });

  it("handles --version, --help, no args, and unknown commands", () => {
    expect(run("--version")).toBe(0);
    expect(out.join("")).toContain("0.1.0");
    expect(run("--help")).toBe(0);
    expect(main(["node", "cli.js"])).toBe(2); // no args
    expect(run("frobnicate")).toBe(2); // unknown command
    expect(err.join("")).toContain("unknown command");
  });
});
