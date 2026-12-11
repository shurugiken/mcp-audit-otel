import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, symlinkSync, statSync, rmSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { transpileModule, ModuleKind, ScriptTarget } from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const modules = ["cli", "schema", "catalog", "report", "catalog/controls"];
let fixture: string;
let direct: string;
let linked: string;
let files: string[];

beforeAll(() => {
  fixture = mkdtempSync(join(here, ".cli-bin-"));
  const compiled = join(fixture, "compiled");
  mkdirSync(join(compiled, "catalog"), { recursive: true });
  files = modules.map((name) => {
    const target = join(compiled, name + ".js");
    const source = readFileSync(resolve(here, "../src", name + ".ts"), "utf8");
    writeFileSync(target, transpileModule(source, {
      compilerOptions: { module: ModuleKind.ESNext, target: ScriptTarget.ES2022 },
    }).outputText);
    return target;
  });
  direct = join(compiled, "cli.js");
  const alias = join(fixture, "mcp-audit-otel");
  if (process.platform === "win32") {
    symlinkSync(compiled, alias, "junction");
    linked = join(alias, "cli.js");
  } else {
    symlinkSync(direct, alias);
    linked = alias;
  }
});

afterAll(() => {
  if (fixture) {
    expect(dirname(fixture)).toBe(here);
    expect(basename(fixture)).toMatch(/^\.cli-bin-/);
    rmSync(fixture, { recursive: true, force: true });
  }
});

function snapshot(paths: string[]) {
  return paths.map((path) => {
    const stat = statSync(path);
    return { path, size: stat.size, mtime: stat.mtimeMs,
      sha256: createHash("sha256").update(readFileSync(path)).digest("hex") };
  });
}

describe("CLI process entry point", () => {
  it.each([
    ["direct", "good", 0], ["direct", "bad", 1],
    ["linked", "good", 0], ["linked", "bad", 1],
  ] as const)("%s invocation validates the %s fixture with status %s", (entry, kind, status) => {
    const input = join(here, "fixtures", "audit-" + kind + ".jsonl");
    const paths = [...files, input];
    const before = snapshot(paths);
    const result = spawnSync(process.execPath,
      [entry === "direct" ? direct : linked, "validate", input, "--format", "json"],
      { encoding: "utf8" });
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(status);
    expect(result.stderr).toBe("");
    const output = JSON.parse(result.stdout);
    expect(output.file).toBe(input);
    expect(output.total).toBeGreaterThan(0);
    expect(output.invalid).toBe(status === 0 ? 0 : output.total - output.valid);
    if (status === 1) expect(output.invalid).toBeGreaterThan(0);
    expect(snapshot(paths)).toEqual(before);
  });

  it("can be imported without running the command or exiting", () => {
    const before = snapshot(files);
    const result = spawnSync(process.execPath, ["--input-type=module", "--eval",
      "await import(" + JSON.stringify(pathToFileURL(direct).href) + "); console.log('imported');"],
      { encoding: "utf8" });
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(result.stdout).toBe("imported\n");
    expect(result.stderr).toBe("");
    expect(snapshot(files)).toEqual(before);
  });
});
