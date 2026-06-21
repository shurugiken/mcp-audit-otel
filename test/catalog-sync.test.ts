import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { getCatalogDocument } from "../src/catalog.js";

const here = dirname(fileURLToPath(import.meta.url));
const catalogJsonPath = resolve(here, "..", "catalog.json");

describe("catalog.json (shipped machine-readable mirror)", () => {
  it("stays in sync with the source-of-truth catalog (run `npm run gen:catalog` if this fails)", () => {
    const onDisk = JSON.parse(readFileSync(catalogJsonPath, "utf8"));
    expect(onDisk).toEqual(getCatalogDocument());
  });
});
