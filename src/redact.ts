/**
 * Parameter redaction. MCP tool/resource arguments routinely contain ePHI, CUI,
 * secrets, or PII. Writing them verbatim into telemetry would turn an audit log
 * into a data-leak. The default posture is therefore to record a privacy-safe
 * DIGEST of the params, never the raw values. Raw capture is opt-in by the
 * consumer (and is their risk to accept).
 */
import { createHash } from "node:crypto";

/**
 * Deterministic JSON: object keys sorted recursively so that semantically equal
 * inputs hash identically regardless of key order. Cycles are guarded.
 */
function stableStringify(value: unknown, seen: WeakSet<object> = new WeakSet()): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (seen.has(value as object)) return '"[circular]"';
  seen.add(value as object);
  let out: string;
  if (Array.isArray(value)) {
    out = "[" + value.map((v) => stableStringify(v, seen)).join(",") + "]";
  } else {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    out =
      "{" +
      keys
        .map(
          (k) =>
            JSON.stringify(k) +
            ":" +
            stableStringify((value as Record<string, unknown>)[k], seen),
        )
        .join(",") +
      "}";
  }
  seen.delete(value as object);
  return out;
}

/**
 * A SHA-256 digest of the params, prefixed `sha256:`. Two identical param sets
 * produce the same digest (useful for correlation/dedup) without revealing the
 * values. Returns undefined for undefined input.
 */
export function sha256Digest(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  const json = stableStringify(value);
  return "sha256:" + createHash("sha256").update(json).digest("hex");
}

/**
 * A non-cryptographic alternative that records only the SHAPE of the params: the
 * sorted top-level key names (for objects) or the type (for primitives/arrays).
 * Reveals which fields were present without their values — handy when auditors
 * want to see that, e.g., a `ssn` field was passed without logging the SSN.
 *
 * Caution: the key NAMES are emitted in cleartext and are not one-way. Do not use
 * keyDigest when the field names are themselves sensitive — prefer the SHA-256
 * default (`sha256Digest`), which is the redactor the middleware uses by default.
 */
export function keyDigest(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (value === null) return "type:null";
  if (Array.isArray(value)) return `array:${value.length}`;
  if (typeof value === "object") {
    return "keys:" + Object.keys(value as Record<string, unknown>).sort().join(",");
  }
  return `type:${typeof value}`;
}

/** Safe raw capture (opt-in): the params as compact JSON, or a marker if it can't serialize. */
export function rawJson(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  try {
    return stableStringify(value);
  } catch {
    return '"[unserializable]"';
  }
}
