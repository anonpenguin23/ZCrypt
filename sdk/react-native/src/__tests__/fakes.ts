/**
 * Test doubles: a node behind an injected `fetch`, and a native module that keeps the Rust
 * session's contract (paths, JSON results, `ERR_ZCRYPT_<KIND>` rejections, a store that only
 * moves forward) with a toy ledger instead of cryptography. A transaction in a block is
 * `pay:<address>:<atomic>`; the Rust side is tested on real proofs in `rust/tests`.
 */
import type { RawModule, RawSession } from "../native";

export const CHAIN_ID = "zcrypt-test";
export const GENESIS = "AB".repeat(32);
export const ALICE = "zc1alice";
export const BOB = "zc1bob";
const PER_PAGE = 10;
const LEAF_PAGE = 4;

function nativeError(kind: string, message: string): Error {
  return Object.assign(new Error(message), { code: `ERR_ZCRYPT_${kind.toUpperCase().replaceAll("-", "_")}` });
}

const b64 = (text: string) => Buffer.from(text).toString("base64");
const unb64 = (text: string) => Buffer.from(text, "base64").toString();

export interface Tx {
  height: number;
  to: string;
  amount: number;
}

/** A ZCrypt node: blocks of payments, a leaf list, a broadcast that lands in the next block. */
export class FakeNode {
  tip = 25;
  genesis = GENESIS;
  txs: Tx[] = [];
  requests: { method: string; path: string; body?: string }[] = [];
  /** Answers queued for the next requests whose path includes the key, before the real one. */
  private queued: { match: string; response: () => Response | Promise<Response> }[] = [];
  broadcastAnswer: (body: string) => Response = () =>
    json({ result: { check_tx: { code: 0 }, tx_result: { code: 0 }, hash: "C0FFEE", height: String(this.tip + 1) } });

  queue(match: string, response: () => Response | Promise<Response>): void {
    this.queued.push({ match, response });
  }

  fetch = async (url: string, init: RequestInit): Promise<Response> => {
    const path = url.replace(/^https?:\/\/[^/]+/, "");
    const method = init.method ?? "GET";
    this.requests.push({ method, path, body: init.body as string | undefined });
    const i = this.queued.findIndex((q) => path.includes(q.match));
    if (i >= 0) return this.queued.splice(i, 1)[0]!.response();
    if (method === "POST") return this.broadcastAnswer(init.body as string);
    if (path === "/status") {
      return json({
        result: {
          node_info: { network: CHAIN_ID },
          sync_info: { earliest_block_hash: this.genesis, latest_block_height: String(this.tip) },
        },
      });
    }
    if (path === '/abci_query?path=%22/chain_id%22') return abci(CHAIN_ID);
    if (path === '/abci_query?path=%22/commit/leaf_page%22') return abci(String(LEAF_PAGE));
    const leaves = /^\/abci_query\?path=%22\/commit\/leaves\/(\d+)%22$/.exec(path);
    if (leaves) {
      const from = Number(leaves[1]);
      const all = this.txs.map((_, n) => `leaf${n}`);
      return abci(all.slice(from, from + LEAF_PAGE).join(","));
    }
    const search = /^\/tx_search\?from=(\d+)&to=(\d+)&page=(\d+)$/.exec(path);
    if (search) {
      const [from, to, page] = search.slice(1).map(Number) as [number, number, number];
      const inRange = this.txs.filter((t) => t.height >= from && t.height <= to);
      const rows = inRange.slice((page - 1) * PER_PAGE, page * PER_PAGE);
      return json({
        result: {
          total_count: String(inRange.length),
          txs: rows.map((t) => ({ height: String(t.height), index: 0, tx: b64(`pay:${t.to}:${t.amount}`), tx_result: { code: 0 } })),
        },
      });
    }
    return new Response("not found", { status: 404 });
  };
}

export function json(value: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(value), { status: 200, ...init });
}

function abci(value: string): Response {
  return json({ result: { response: { code: 0, value: b64(value) } } });
}

interface Store {
  version: 1;
  chainTag: string;
  scanHeight: number;
  birthday: number;
  earlierUnscanned: boolean;
  coins: number[];
  history: { type: "received" | "sent"; height: number; amount: string }[];
}

const zcrypt = (atomic: number) => String(atomic / 1_000_000);

function parseNode(status: string, chainId: string) {
  const s = JSON.parse(status).result;
  const id = unb64(JSON.parse(chainId).result.response.value);
  const genesisHash = s.sync_info.earliest_block_hash as string;
  return {
    chainId: id,
    genesisHash,
    latestHeight: Number(s.sync_info.latest_block_height),
    chainTag: `${id}:${genesisHash}`,
    indexLag: 2,
    birthMargin: 10,
  };
}

function summarize(store: Store) {
  const spendable = store.coins.reduce((a, b) => a + b, 0);
  return JSON.stringify({
    chainTag: store.chainTag,
    scanHeight: store.scanHeight,
    birthday: store.birthday,
    earlierUnscanned: store.earlierUnscanned,
    spendable: zcrypt(spendable),
    spendableAtomic: String(spendable),
    coins: store.coins.length,
    history: [...store.history].reverse(),
  });
}

export class FakeSession implements RawSession {
  calls: string[] = [];
  private owner: string | null = null;
  private store: Store | null = null;
  private rows: { height: number; to: string; amount: number }[] = [];
  private leaves = 0;
  private plan: { to: string; amount: number } | null = null;
  private proved = false;

  private keys(): string {
    if (this.owner === null) throw nativeError("closed", "the ZCrypt session is not open");
    return this.owner;
  }

  private open(): Store {
    this.keys();
    if (!this.store) throw nativeError("no-store", "no coin store is open");
    return this.store;
  }

  async openSeed(seed: Uint8Array) {
    if (seed.length !== 64) throw nativeError("seed", `the seed must be 64 bytes, got ${seed.length}`);
    this.owner = ALICE;
  }
  async openMnemonic(phrase: string) {
    if (phrase.trim().split(/\s+/).length < 12) throw nativeError("mnemonic", "not a BIP-39 phrase");
    this.owner = ALICE;
  }
  async address() {
    return this.keys();
  }
  async close() {
    this.owner = null;
    this.store = null;
  }
  async isOpen() {
    return this.owner !== null;
  }
  async openStore(status: string, chainId: string, saved: Uint8Array | null, birthHeight: number | null) {
    this.keys();
    const node = parseNode(status, chainId);
    if (saved) {
      const store = JSON.parse(Buffer.from(saved).toString()) as Store;
      if (store.chainTag !== node.chainTag) throw nativeError("chain-mismatch", "another chain");
      this.store = store;
    } else {
      const start = birthHeight === null ? 0 : Math.min(Math.max(birthHeight - 1, 0), node.latestHeight);
      this.store = {
        version: 1,
        chainTag: node.chainTag,
        scanHeight: start,
        birthday: start + 1,
        earlierUnscanned: start > 0,
        coins: [],
        history: [],
      };
    }
    this.calls.push(`openStore(${saved ? "saved" : `new@${birthHeight}`})`);
    return JSON.stringify(node);
  }
  async storeJson() {
    return JSON.stringify(this.open());
  }
  async summary() {
    return summarize(this.open());
  }
  async restartOffers(latestHeight: number) {
    const store = this.open();
    const first = Math.max(latestHeight - 86_400 - 10, 1);
    const offers = first < store.birthday ? [{ birthday: "genesis", height: first }] : [];
    this.calls.push(`restartOffers(${latestHeight})`);
    return JSON.stringify(offers);
  }
  async restart(birthday: string, latestHeight: number) {
    const store = this.open();
    const days = /^days:(\d+)$/.exec(birthday);
    if (birthday !== "genesis" && !days) throw nativeError("store", `an unknown birthday ${birthday}`);
    const height = birthday === "genesis" ? 1 : Math.max(latestHeight - Number(days![1]) * 86_400 - 10, 1);
    const found = Math.min(Infinity, ...store.history.map((h) => h.height));
    if (height > found) throw nativeError("restart-later", `found in ${found}`);
    this.store = {
      ...store,
      birthday: height,
      scanHeight: height - 1,
      earlierUnscanned: false,
      coins: [],
      // A scan again re-finds what was received; what the wallet sent is its own record.
      history: store.history.filter((h) => h.type === "sent"),
    };
    this.calls.push(`restart(${birthday})`);
    return summarize(this.store);
  }
  async confirmNothingEarlier() {
    const store = this.open();
    store.earlierUnscanned = false;
    return summarize(store);
  }
  async scanBegin() {
    this.keys();
    this.rows = [];
    this.calls.push("scanBegin");
  }
  async scanAddPage(page: string) {
    const r = JSON.parse(page).result;
    const txs = r.txs.map((t: { height: string; tx: string }) => {
      const [, to, amount] = unb64(t.tx).split(":");
      return { height: Number(t.height), to: to!, amount: Number(amount) };
    });
    this.rows.push(...txs);
    const heights = txs.map((t: { height: number }) => t.height);
    return JSON.stringify({
      total: Number(r.total_count),
      count: txs.length,
      maxHeight: heights.length ? Math.max(...heights) : null,
    });
  }
  async scanCommit(coveredTo: number, partial: boolean) {
    const owner = this.keys();
    const store = this.open();
    let rows = this.rows;
    this.rows = [];
    let to = coveredTo;
    if (partial) {
      if (rows.length === 0) to = store.scanHeight;
      else {
        const cut = Math.max(...rows.map((r) => r.height));
        rows = rows.filter((r) => r.height < cut);
        to = cut - 1;
      }
    }
    if (to < store.scanHeight) throw nativeError("input", "cannot scan back");
    const received = rows.filter((r) => r.to === owner && r.height > store.scanHeight);
    for (const r of received) {
      store.coins.push(r.amount);
      store.history.push({ type: "received", height: r.height, amount: zcrypt(r.amount) });
    }
    store.scanHeight = to;
    this.calls.push(`scanCommit(${to}${partial ? ",partial" : ""})`);
    return JSON.stringify({
      received: received.map((r) => ({ height: r.height, amount: zcrypt(r.amount) })),
      spent: 0,
      height: to,
    });
  }
  async leavesCount() {
    this.keys();
    return this.leaves;
  }
  async leavesAppend(reply: string) {
    this.keys();
    const value = unb64(JSON.parse(reply).result.response.value);
    const n = value === "" ? 0 : value.split(",").length;
    this.leaves += n;
    return n;
  }
  async leavesStillValid() {
    return true;
  }
  async planTransfer(to: string, amountAtomic: string) {
    const store = this.open();
    const amount = Number(amountAtomic);
    const balance = store.coins.reduce((a, b) => a + b, 0);
    if (amount + 10_000 > balance) throw nativeError("insufficient-funds", "not enough ZCRYPT");
    this.plan = { to, amount };
    return JSON.stringify({
      to: { address: to, short: to, fingerprint: "AAAA-BBBB-CCCC" },
      amount: zcrypt(amount),
      fee: "0.01",
      change: zcrypt(balance - amount - 10_000),
      inputs: store.coins.length,
    });
  }
  async discardPlan() {
    this.plan = null;
    this.proved = false;
  }
  async proveTransfer() {
    this.open();
    if (!this.plan) throw nativeError("no-plan", "no reviewed transfer");
    this.proved = true;
    this.calls.push(`prove(leaves=${this.leaves})`);
    return JSON.stringify({ jsonrpc: "2.0", id: 1, method: "broadcast_tx_commit", params: { tx: b64(`pay:${this.plan.to}:${this.plan.amount}`) } });
  }
  async recordBroadcast(answer: string) {
    const store = this.open();
    if (!this.proved || !this.plan) throw nativeError("no-proved", "nothing proved");
    const r = JSON.parse(answer).result;
    if (r.check_tx.code !== 0) throw nativeError("node-refused", `mempool: ${r.check_tx.log}`);
    const spent = this.plan.amount + 10_000;
    const total = store.coins.reduce((a, b) => a + b, 0);
    store.coins = [total - spent];
    store.history.push({ type: "sent", height: Number(r.height), amount: zcrypt(this.plan.amount) });
    this.plan = null;
    this.proved = false;
    return JSON.stringify({ hash: r.hash, height: Number(r.height) });
  }
}

export function fakeModule(supported = true): RawModule & { sessions: FakeSession[] } {
  const sessions: FakeSession[] = [];
  return {
    supported,
    sessions,
    Session: class {
      constructor() {
        const s = new FakeSession();
        sessions.push(s);
        return s;
      }
    } as unknown as new () => RawSession,
    sdkVersion: async () => "0.1.0",
    describeAddress: async (text) => {
      const address = text.trim();
      if (!address.startsWith("zc1")) throw nativeError("address", `not a ZCrypt address: ${address}`);
      return JSON.stringify({ address, kind: "normal", short: address, fingerprint: "AAAA-BBBB-CCCC" });
    },
    parseAmount: async (text) => {
      if (!/^\d+(\.\d{1,6})?$/.test(text)) throw nativeError("amount", `not a ZCRYPT amount: ${text}`);
      return String(Math.round(Number(text) * 1_000_000));
    },
    formatAmount: async (atomic) => zcrypt(Number(atomic)),
    fee: async () => "0.01",
    nodePaths: async () =>
      JSON.stringify({
        status: "/status",
        chainId: "/abci_query?path=%22/chain_id%22",
        leafPage: "/abci_query?path=%22/commit/leaf_page%22",
        txSearchPerPage: PER_PAGE,
        indexLag: 2,
      }),
    txSearchPath: async (from, to, page) => `/tx_search?from=${from}&to=${to}&page=${page}`,
    leavesPath: async (from) => `/abci_query?path=%22/commit/leaves/${from}%22`,
    parseLeafPage: async (reply) => Number(unb64(JSON.parse(reply).result.response.value)),
    nodeInfo: async (status, chainId) => JSON.stringify(parseNode(status, chainId)),
    storeSummary: async (bytes) => summarize(JSON.parse(Buffer.from(bytes).toString()) as Store),
  };
}

/** Storage that keeps the bytes in memory and counts saves. */
export class MemoryStorage {
  stores = new Map<string, Uint8Array>();
  saves: string[] = [];
  accounts = new Set<string>();
  async load(chainTag: string, account: string) {
    this.accounts.add(account);
    return this.stores.get(chainTag) ?? null;
  }
  async save(chainTag: string, account: string, bytes: Uint8Array) {
    this.accounts.add(account);
    this.stores.set(chainTag, bytes);
    this.saves.push(chainTag);
  }
  scanHeight(chainTag: string): number | undefined {
    const bytes = this.stores.get(chainTag);
    return bytes ? (JSON.parse(Buffer.from(bytes).toString()) as Store).scanHeight : undefined;
  }
}
