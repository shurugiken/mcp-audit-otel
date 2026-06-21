import { describe, it, expect } from "vitest";
import { sha256Digest, keyDigest, rawJson } from "../src/redact.js";

describe("sha256Digest", () => {
  it("is deterministic and key-order independent", () => {
    const a = sha256Digest({ b: 2, a: 1 });
    const b = sha256Digest({ a: 1, b: 2 });
    expect(a).toBe(b);
    expect(a).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it("differs for different values", () => {
    expect(sha256Digest({ a: 1 })).not.toBe(sha256Digest({ a: 2 }));
  });

  it("returns undefined for undefined", () => {
    expect(sha256Digest(undefined)).toBeUndefined();
  });

  it("never reveals the raw value", () => {
    const digest = sha256Digest({ ssn: "123-45-6789" });
    expect(digest).not.toContain("123-45-6789");
  });

  it("handles circular references without throwing", () => {
    const obj: Record<string, unknown> = { a: 1 };
    obj.self = obj;
    expect(() => sha256Digest(obj)).not.toThrow();
  });
});

describe("keyDigest", () => {
  it("lists sorted top-level keys without values", () => {
    expect(keyDigest({ ssn: "x", name: "y" })).toBe("keys:name,ssn");
  });
  it("describes arrays and primitives by shape", () => {
    expect(keyDigest([1, 2, 3])).toBe("array:3");
    expect(keyDigest("hello")).toBe("type:string");
    expect(keyDigest(undefined)).toBeUndefined();
  });
});

describe("rawJson", () => {
  it("serializes params deterministically (opt-in raw capture)", () => {
    expect(rawJson({ b: 2, a: 1 })).toBe('{"a":1,"b":2}');
    expect(rawJson(undefined)).toBeUndefined();
  });
});
