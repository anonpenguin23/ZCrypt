/**
 * HTTP to a ZCrypt node (CometBFT JSON-RPC and ABCI queries). The Rust core does no I/O: it
 * names the paths and parses the replies, and this client moves the bytes. `fetch` is
 * injectable, so an app can route through its own stack (a proxy, Tor, certificate pinning)
 * and tests can stand in for the node.
 *
 * Rate limits are part of the protocol: ZCrypt's public edge answers 429 with `Retry-After`
 * when a client reads too fast. A 429 (and, for reads, a 503) is retried after the wait the
 * node asked for, or a doubling back-off when it named none. Any other failure is reported at
 * once with its kind: nothing else is retried here, so an app sees every real fault.
 */
import { ZcryptError } from "./errors";

export type Fetch = (input: string, init: RequestInit) => Promise<Response>;

export interface NodeClientOptions {
  /** The node's RPC URL, for example `https://rpc.zcrypt.network`. */
  url: string;
  /** Defaults to the global `fetch`. */
  fetch?: Fetch;
  /**
   * Plain `http://` is accepted only for a loopback host unless this is set: over a network an
   * unencrypted reply can be rewritten to feed a wallet a forged chain. Set it for a devnet on
   * your LAN, never for a public node.
   */
  allowInsecureHttp?: boolean;
  /** One read. A `tx_search` page holds up to ten transfers of 2 to 4 MB each. Default 240 s. */
  readTimeoutMs?: number;
  /** The broadcast: uploads about 2.8 MB, answered after a block includes it. Default 180 s. */
  broadcastTimeoutMs?: number;
  /** Retries of one request after a 429/503. Default 5. */
  maxRetries?: number;
  /** The longest wait the client accepts; a node that asks for more fails `rate-limited`. Default 60 s. */
  maxRetryWaitMs?: number;
  /** The first back-off when the node names no wait; it doubles per retry. Default 1 s. */
  baseBackoffMs?: number;
  /** For tests. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** For tests: `Date.now`. */
  now?: () => number;
}

const DEFAULTS = {
  readTimeoutMs: 240_000,
  broadcastTimeoutMs: 180_000,
  maxRetries: 5,
  maxRetryWaitMs: 60_000,
  baseBackoffMs: 1_000,
};

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

/** `https://node.example/` to `https://node.example`; throws `url` for anything else. */
export function normalizeNodeUrl(url: string, allowInsecureHttp = false): string {
  const trimmed = url.trim().replace(/\/+$/, "");
  const match = /^(https?):\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)(?::\d+)?(?:\/[^?#]*)?$/i.exec(trimmed);
  if (!match) {
    throw new ZcryptError("url", `not a node URL: "${url}" (expected https://host[:port][/path])`);
  }
  const scheme = match[1]!.toLowerCase();
  const host = match[2]!.toLowerCase().replace(/^\[|\]$/g, "");
  if (scheme === "http" && !allowInsecureHttp && !LOOPBACK_HOSTS.has(host)) {
    throw new ZcryptError(
      "url",
      `refused plain http to ${host}: use https, or set allowInsecureHttp for a devnet you run`,
    );
  }
  return trimmed;
}

/**
 * The wait a `Retry-After` header asks for, in milliseconds: delta-seconds or an HTTP date.
 * `undefined` when the header is missing or unreadable.
 */
export function parseRetryAfter(value: string | null, now: number): number | undefined {
  if (value === null) return undefined;
  const text = value.trim();
  if (/^\d+$/.test(text)) return Number(text) * 1000;
  const date = Date.parse(text);
  return Number.isNaN(date) ? undefined : Math.max(0, date - now);
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(aborted());
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(aborted());
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function aborted(): ZcryptError {
  return new ZcryptError("aborted", "cancelled");
}

/** A reply: its text when it succeeded, else its status and `Retry-After`. */
interface Answer {
  status: number;
  retryAfter: string | null;
  text?: string;
}

export class NodeClient {
  readonly url: string;
  private readonly fetch: Fetch;
  private readonly options: typeof DEFAULTS;
  private readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  private readonly now: () => number;

  constructor(options: NodeClientOptions) {
    this.url = normalizeNodeUrl(options.url, options.allowInsecureHttp);
    const fetchImpl = options.fetch ?? (globalThis.fetch as Fetch | undefined);
    if (!fetchImpl) throw new ZcryptError("unsupported", "no fetch: pass one in the options");
    this.fetch = fetchImpl;
    this.options = {
      readTimeoutMs: options.readTimeoutMs ?? DEFAULTS.readTimeoutMs,
      broadcastTimeoutMs: options.broadcastTimeoutMs ?? DEFAULTS.broadcastTimeoutMs,
      maxRetries: options.maxRetries ?? DEFAULTS.maxRetries,
      maxRetryWaitMs: options.maxRetryWaitMs ?? DEFAULTS.maxRetryWaitMs,
      baseBackoffMs: options.baseBackoffMs ?? DEFAULTS.baseBackoffMs,
    };
    this.sleep = options.sleep ?? defaultSleep;
    this.now = options.now ?? Date.now;
  }

  /** GET `path` (from the bridge's path functions); the reply's text. */
  get(path: string, signal?: AbortSignal): Promise<string> {
    return this.request(`${this.url}${path}`, { method: "GET" }, this.options.readTimeoutMs, [429, 503], signal);
  }

  /**
   * POST a JSON-RPC body (the proved transfer's); the reply's text. Only a 429 is retried: the
   * edge refused it before the node saw it. Any other failure may have reached the node, and a
   * transfer is never sent twice from here: the next sync shows whether it landed.
   */
  broadcast(body: string, signal?: AbortSignal): Promise<string> {
    return this.request(
      `${this.url}/`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body },
      this.options.broadcastTimeoutMs,
      [429],
      signal,
    );
  }

  private async request(
    url: string,
    init: RequestInit,
    timeoutMs: number,
    retryOn: number[],
    signal?: AbortSignal,
  ): Promise<string> {
    for (let attempt = 0; ; attempt += 1) {
      const response = await this.once(url, init, timeoutMs, signal);
      if (response.text !== undefined) return response.text;
      if (!retryOn.includes(response.status)) {
        throw new ZcryptError("http", `the node answered HTTP ${response.status} for ${url}`, {
          status: response.status,
        });
      }
      const asked = parseRetryAfter(response.retryAfter, this.now());
      const wait = asked ?? this.options.baseBackoffMs * 2 ** attempt;
      if (attempt >= this.options.maxRetries || wait > this.options.maxRetryWaitMs) {
        throw new ZcryptError(
          "rate-limited",
          `the node is rate-limiting (HTTP ${response.status}) and asked to wait ${Math.ceil(wait / 1000)} s`,
          { status: response.status, retryAfterMs: wait },
        );
      }
      await this.sleep(wait, signal);
    }
  }

  /** One request; the timeout covers the whole body, not only the headers. */
  private async once(url: string, init: RequestInit, timeoutMs: number, signal?: AbortSignal): Promise<Answer> {
    if (signal?.aborted) throw aborted();
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal?.addEventListener("abort", onAbort, { once: true });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    try {
      const response = await this.fetch(url, { ...init, signal: controller.signal });
      if (!response.ok) {
        return { status: response.status, retryAfter: response.headers.get("Retry-After") };
      }
      return { status: response.status, retryAfter: null, text: await response.text() };
    } catch (err) {
      if (timedOut) {
        throw new ZcryptError("timeout", `the node at ${url} did not answer within ${timeoutMs / 1000} s`);
      }
      if (signal?.aborted) throw aborted();
      const reason = err instanceof Error ? err.message : String(err);
      throw new ZcryptError("network", `the node at ${url} did not answer: ${reason}`, { cause: err });
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  }
}
