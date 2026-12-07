import { describe, expect, it, vi } from "vitest";

import { isZcryptError } from "../errors";
import { NodeClient, normalizeNodeUrl, parseRetryAfter } from "../node";

const ok = (text: string) => new Response(text, { status: 200 });
const status = (code: number, headers: Record<string, string> = {}) => new Response("", { status: code, headers });

function client(responses: (() => Response | Promise<Response>)[], options: Partial<ConstructorParameters<typeof NodeClient>[0]> = {}) {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => responses.shift()!());
  const sleep = vi.fn(async (_ms: number, _signal?: AbortSignal) => {});
  const node = new NodeClient({ url: "https://rpc.example", fetch, sleep, now: () => 1_000_000, ...options });
  return { node, fetch, sleep };
}

async function rejection(promise: Promise<unknown>) {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("expected a rejection");
}

describe("normalizeNodeUrl", () => {
  it("accepts https and loopback http, and drops trailing slashes", () => {
    expect(normalizeNodeUrl(" https://rpc.zcrypt.network/ ")).toBe("https://rpc.zcrypt.network");
    expect(normalizeNodeUrl("https://node.example:8443/rpc//")).toBe("https://node.example:8443/rpc");
    expect(normalizeNodeUrl("http://127.0.0.1:36657")).toBe("http://127.0.0.1:36657");
    expect(normalizeNodeUrl("http://localhost:36657")).toBe("http://localhost:36657");
    expect(normalizeNodeUrl("http://[::1]:36657")).toBe("http://[::1]:36657");
  });

  it("refuses plain http to another host unless asked, and anything that is not a URL", () => {
    expect(() => normalizeNodeUrl("http://10.0.2.2:36657")).toThrow(/refused plain http/);
    expect(normalizeNodeUrl("http://10.0.2.2:36657", true)).toBe("http://10.0.2.2:36657");
    for (const bad of ["", "rpc.example", "ftp://rpc.example", "https://", "https://a.example?x=1"]) {
      expect(() => normalizeNodeUrl(bad)).toThrow(expect.objectContaining({ kind: "url" }));
    }
  });
});

describe("parseRetryAfter", () => {
  it("reads delta-seconds and HTTP dates", () => {
    const now = Date.parse("2026-11-26T12:00:00Z");
    expect(parseRetryAfter("7", now)).toBe(7_000);
    expect(parseRetryAfter("Thu, 26 Nov 2026 12:00:30 GMT", now)).toBe(30_000);
    expect(parseRetryAfter("Thu, 26 Nov 2026 11:00:00 GMT", now)).toBe(0);
    expect(parseRetryAfter(null, now)).toBeUndefined();
    expect(parseRetryAfter("soon", now)).toBeUndefined();
  });
});

describe("NodeClient", () => {
  it("waits as long as Retry-After asks, then reads", async () => {
    const { node, fetch, sleep } = client([() => status(429, { "Retry-After": "3" }), () => ok("body")]);
    await expect(node.get("/status")).resolves.toBe("body");
    expect(sleep).toHaveBeenCalledExactlyOnceWith(3_000, undefined);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[0]).toEqual(["https://rpc.example/status", expect.objectContaining({ method: "GET" })]);
  });

  it("backs off by doubling when a 503 names no wait", async () => {
    const { node, sleep } = client([() => status(503), () => status(503), () => ok("body")]);
    await expect(node.get("/status")).resolves.toBe("body");
    expect(sleep.mock.calls.map((c) => c[0])).toEqual([1_000, 2_000]);
  });

  it("fails rate-limited when the node asks for longer than the client accepts", async () => {
    const { node, sleep } = client([() => status(429, { "Retry-After": "600" })]);
    const err = await rejection(node.get("/status"));
    expect(err).toMatchObject({ kind: "rate-limited", status: 429, retryAfterMs: 600_000 });
    expect(sleep).not.toHaveBeenCalled();
  });

  it("fails rate-limited after the last retry", async () => {
    const { node, fetch } = client(Array.from({ length: 3 }, () => () => status(429, { "Retry-After": "1" })), {
      maxRetries: 2,
    });
    expect(await rejection(node.get("/status"))).toMatchObject({ kind: "rate-limited" });
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it("reports any other HTTP error at once", async () => {
    const { node, fetch } = client([() => status(500)]);
    expect(await rejection(node.get("/status"))).toMatchObject({ kind: "http", status: 500 });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("retries a broadcast only on 429, never on 503", async () => {
    const posted = client([() => status(429, { "Retry-After": "1" }), () => ok("accepted")]);
    await expect(posted.node.broadcast("{}")).resolves.toBe("accepted");
    expect(posted.fetch.mock.calls[0]).toEqual([
      "https://rpc.example/",
      expect.objectContaining({ method: "POST", body: "{}", headers: { "Content-Type": "application/json" } }),
    ]);

    const unavailable = client([() => status(503), () => ok("never")]);
    expect(await rejection(unavailable.node.broadcast("{}"))).toMatchObject({ kind: "http", status: 503 });
    expect(unavailable.fetch).toHaveBeenCalledTimes(1);
  });

  it("names a network failure, a timeout and a cancellation", async () => {
    const down = client([() => Promise.reject(new TypeError("Network request failed"))]);
    expect(await rejection(down.node.get("/status"))).toMatchObject({ kind: "network" });

    const hanging = (_url: string, init: RequestInit) =>
      new Promise<Response>((_, reject) => init.signal!.addEventListener("abort", () => reject(new Error("aborted"))));
    const slow = new NodeClient({ url: "https://rpc.example", fetch: hanging, readTimeoutMs: 20 });
    expect(await rejection(slow.get("/status"))).toMatchObject({ kind: "timeout" });

    const controller = new AbortController();
    const pending = slow.get("/status", controller.signal);
    controller.abort();
    expect(await rejection(pending)).toMatchObject({ kind: "aborted" });
    controller.abort();
    expect(await rejection(slow.get("/status", controller.signal))).toMatchObject({ kind: "aborted" });
  });

  it("covers the body with the timeout, not only the headers", async () => {
    const stalled = (_url: string, init: RequestInit) =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            start(c) {
              init.signal!.addEventListener("abort", () => c.error(new Error("aborted")));
            },
          }),
          { status: 200 },
        ),
      );
    const node = new NodeClient({ url: "https://rpc.example", fetch: stalled, readTimeoutMs: 20 });
    const err = await rejection(node.get("/tx_search"));
    expect(isZcryptError(err, "timeout")).toBe(true);
  });
});
