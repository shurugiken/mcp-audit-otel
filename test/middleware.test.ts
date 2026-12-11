import { describe, it, expect, beforeEach, vi } from "vitest";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { logs, SeverityNumber } from "@opentelemetry/api-logs";
import { withAudit, resetAuditLogger } from "../src/index.js";
import { installCapturingProvider, type Capture } from "./helpers.js";

/** A tiny stand-in for the MCP SDK Server: stores the last registered handler. */
function fakeServer() {
  return {
    registered: undefined as undefined | ((req: unknown, extra: unknown) => unknown),
    setRequestHandler(_schema: unknown, handler: (req: unknown, extra: unknown) => unknown) {
      this.registered = handler;
    },
  };
}

let capture: Capture;
beforeEach(() => {
  capture = installCapturingProvider();
});

describe("withAudit", () => {
  it("emits a success event around an audited handler and returns its result", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server, { transport: "tcp", serverAddress: "mcp.local" });
    server.setRequestHandler({}, async () => ({ ok: true }));

    const result = await server.registered!(
      { method: "tools/call", params: { name: "search_db", arguments: { q: "secret" } } },
      { authInfo: { clientId: "client-1" }, sessionId: "sess-1" },
    );

    expect(result).toEqual({ ok: true });
    expect(capture.records).toHaveLength(1);
    const r = capture.records[0]!;
    expect(r.eventName).toBe("mcp.audit.tool_call");
    expect(r.severityNumber).toBe(SeverityNumber.INFO);
    expect(r.attributes?.["user.id"]).toBe("client-1");
    expect(r.attributes?.["gen_ai.tool.name"]).toBe("search_db");
    expect(r.attributes?.["mcp.session.id"]).toBe("sess-1");
    expect(r.attributes?.["network.transport"]).toBe("tcp");
    expect(r.attributes?.["mcp.audit.outcome"]).toBe("success");
    // raw arguments must NOT leak — only a digest
    expect(JSON.stringify(r.attributes)).not.toContain("secret");
    expect(String(r.attributes?.["mcp.audit.params.digest"])).toMatch(/^sha256:/);
  });

  it("emits a failure event with error_type and rethrows", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server);
    server.setRequestHandler({}, async () => {
      throw Object.assign(new Error("denied"), { code: -32001 });
    });

    await expect(
      server.registered!({ method: "tools/call", params: { name: "x" } }, {}),
    ).rejects.toThrow("denied");

    expect(capture.records).toHaveLength(1);
    const r = capture.records[0]!;
    expect(r.severityNumber).toBe(SeverityNumber.ERROR);
    expect(r.attributes?.["mcp.audit.outcome"]).toBe("failure");
    expect(r.attributes?.["error.type"]).toBe("jsonrpc_-32001");
    expect(r.attributes?.["user.id"]).toBe("anonymous");
  });

  it("does not audit methods outside the instrumented set", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server);
    server.setRequestHandler({}, async () => ["a", "b"]);

    const result = await server.registered!({ method: "tools/list", params: {} }, {});
    expect(result).toEqual(["a", "b"]);
    expect(capture.records).toHaveLength(0);
  });

  it("uses a custom getActor when provided", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server, {
      getActor: (extra) => (extra as { user?: string })?.user,
    });
    server.setRequestHandler({}, async () => null);
    await server.registered!(
      { method: "resources/read", params: { uri: "file:///x" } },
      { user: "alice" },
    );
    const r = capture.records[0]!;
    expect(r.attributes?.["user.id"]).toBe("alice");
    expect(r.attributes?.["mcp.resource.uri"]).toBe("file:///x");
  });

  it("labels resources/subscribe as resource_subscribe, not resource_read", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server);
    server.setRequestHandler({}, async () => null);
    await server.registered!({ method: "resources/subscribe", params: { uri: "file:///x" } }, {});
    const r = capture.records[0]!;
    expect(r.eventName).toBe("mcp.audit.resource_subscribe");
    expect(r.attributes?.["mcp.resource.uri"]).toBe("file:///x");
  });

  it("is idempotent — wrapping the same server twice does not double-emit", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server);
    withAudit(server as unknown as Server); // second call must be a no-op
    server.setRequestHandler({}, async () => ({ ok: true }));
    await server.registered!(
      { method: "tools/call", params: { name: "x" } },
      { authInfo: { clientId: "c" } },
    );
    expect(capture.records).toHaveLength(1);
  });

  it("degrades to unaudited (never breaks the handler) when a custom getActor throws", async () => {
    const server = fakeServer();
    let captured: unknown;
    withAudit(server as unknown as Server, {
      getActor: () => {
        throw new Error("actor boom");
      },
      onError: (e) => (captured = e),
    });
    server.setRequestHandler({}, async () => ({ ok: 1 }));
    const result = await server.registered!({ method: "tools/call", params: { name: "x" } }, {});
    expect(result).toEqual({ ok: 1 }); // handler still ran
    expect(captured).toBeInstanceOf(Error); // error routed to onError
    expect(capture.records).toHaveLength(0); // nothing emitted
  });

  it("applies a custom redactTarget so sensitive URIs are not recorded in cleartext", async () => {
    const server = fakeServer();
    withAudit(server as unknown as Server, {
      redactTarget: (_method, target) => target.split("?")[0]!, // strip query string
    });
    server.setRequestHandler({}, async () => null);
    await server.registered!(
      { method: "resources/read", params: { uri: "https://x/file?X-Amz-Signature=secrettoken" } },
      {},
    );
    const r = capture.records[0]!;
    expect(r.attributes?.["mcp.resource.uri"]).toBe("https://x/file");
    expect(JSON.stringify(r.attributes)).not.toContain("secrettoken");
  });

  it.each(["success", "failure"] as const)(
    "preserves handler %s when both emit and onError throw",
    async (outcome) => {
      const emitError = new Error("logger failed");
      const emit = vi.fn(() => { throw emitError; });
      logs.disable();
      logs.setGlobalLoggerProvider({ getLogger: () => ({ emit, enabled: () => true }) });
      resetAuditLogger();
      const onError = vi.fn(() => { throw new Error("callback failed"); });
      const handlerError = new Error("handler failed");
      const result = { ok: true };
      const handler = vi.fn(async () => {
        if (outcome === "failure") throw handlerError;
        return result;
      });
      const server = fakeServer();
      withAudit(server as unknown as Server, { onError });
      server.setRequestHandler({}, handler);

      const response = server.registered!({ method: "tools/call", params: { name: "x" } }, {});
      if (outcome === "failure") {
        await expect(response).rejects.toBe(handlerError);
      } else {
        await expect(response).resolves.toBe(result);
      }
      expect(handler).toHaveBeenCalledTimes(1);
      expect(emit).toHaveBeenCalledTimes(1);
      expect(onError).toHaveBeenCalledTimes(1);
      expect(onError).toHaveBeenCalledWith(emitError);
    },
  );

  it.each(
    (["getActor", "redactParams", "redactTarget"] as const).flatMap((callback) =>
      (["success", "failure"] as const).map((outcome) => ({ callback, outcome })),
    ),
  )(
    "preserves handler $outcome when $callback and onError throw",
    async ({ callback, outcome }) => {
      const setupError = new Error("setup failed");
      const onError = vi.fn(() => { throw new Error("callback failed"); });
      const handlerError = new Error("handler failed");
      const result = { ok: true };
      const handler = vi.fn(async () => {
        if (outcome === "failure") throw handlerError;
        return result;
      });
      const server = fakeServer();
      withAudit(server as unknown as Server, {
        [callback]: () => { throw setupError; },
        onError,
      });
      server.setRequestHandler({}, handler);

      const response = server.registered!({ method: "tools/call", params: { name: "x" } }, {});
      if (outcome === "failure") {
        await expect(response).rejects.toBe(handlerError);
      } else {
        await expect(response).resolves.toBe(result);
      }
      expect(handler).toHaveBeenCalledTimes(1);
      expect(onError).toHaveBeenCalledTimes(1);
      expect(onError).toHaveBeenCalledWith(setupError);
      expect(capture.records).toHaveLength(0);
    },
  );
});
