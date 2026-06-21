// Regenerates the machine-readable catalog.json mirror from the source-of-truth
// catalog (src/catalog/controls.ts). Run after editing controls:
//   npm run gen:catalog
// (the npm script builds first, then runs this against dist/catalog.js).
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { getCatalogDocument } from "../dist/catalog.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const target = resolve(root, "catalog.json");
writeFileSync(target, JSON.stringify(getCatalogDocument(), null, 2) + "\n");
console.log(`catalog.json regenerated (${getCatalogDocument().controls.length} controls)`);
