import { describe, expect, it, vi } from "vitest";

import { isZcryptError } from "../errors";
import { Bridge } from "../native";
import { ZcryptWallet, type WalletOptions } from "../wallet";
import { ALICE, BOB, CHAIN_ID, FakeNode, GENESIS, MemoryStorage, fakeModule, json } from "./fakes";

const TAG = `${CHAIN_ID}:${GENESIS}`;
const PHRASE = "abandon ".repeat(11) + "about";

async function setup(options: Partial<WalletOptions> = {}) {
  const node = new FakeNode();
  const storage = new MemoryStorage();
  const module = fakeModule();
  const sleep = vi.fn(async (_ms: number, _signal?: AbortSignal) => {});
  const wallet = await ZcryptWallet.open(
    new Bridge(module),
    { mnemonic: PHRASE },
    { node: { url: "https://rpc.example", fetch: node.fetch, sleep }, storage, syncWindowBlocks: 10, ...options },
  );
  return { node, storage, module, wallet, sleep, session: module.sessions[0]! };
}

const searches = (node: FakeNode) => node.requests.filter((r) => r.path.startsWith("/tx_search")).map((r) => r.path);

describe("ZcryptWallet.open", () => {
  it("opens from a phrase or a seed, and refuses what the core refuses", async () => {
    const { wallet } = await setup();
    await expect(wallet.address()).resolves.toBe(ALICE);

    const bridge = new Bridge(fakeModule());
    const options = { node: { url: "https://rpc.example", fetch: new FakeNode().fetch }, storage: new MemoryStorage() };
    await expect(ZcryptWallet.open(bridge, { seed: new Uint8Array(64) }, options)).resolves.toBeInstanceOf(ZcryptWallet);
    await expect(ZcryptWallet.open(bridge, { seed: new Uint8Array(32) }, options)).rejects.toMatchObject({ kind: "seed" });
    await expect(ZcryptWallet.open(bridge, { mnemonic: "two words" }, options)).rejects.toMatchObject({ kind: "mnemonic" });
    await expect(ZcryptWallet.open(new Bridge(fakeModule(false)), { mnemonic: PHRASE }, options)).rejects.toMatchObject({
      kind: "unsupported",
    });
    await expect(
      ZcryptWallet.open(bridge, { mnemonic: PHRASE }, { ...options, node: { url: "http://node.example" } }),
    ).rejects.toMatchObject({ kind: "url" });
  });
});

describe("sync", () => {
  it("scans from genesis to the tip less the index lag, one window and one save at a time", async () => {
    const { node, storage, wallet } = await setup();
    node.txs = [
      { height: 4, to: ALICE, amount: 2_000_000 },
      { height: 12, to: BOB, amount: 1_000_000 },
      { height: 22, to: ALICE, amount: 500_000 },
    ];
    const progress: unknown[] = [];
    const result = await wallet.sync({ onProgress: (p) => progress.push(p) });

    expect(searches(node)).toEqual([
      "/tx_search?from=1&to=10&page=1",
      "/tx_search?from=11&to=20&page=1",
      "/tx_search?from=21&to=23&page=1",
    ]);
    expect(progress).toEqual([
      { scannedTo: 10, target: 23 },
      { scannedTo: 20, target: 23 },
      { scannedTo: 23, target: 23 },
    ]);
    expect(result.node).toMatchObject({ chainId: CHAIN_ID, chainTag: TAG, latestHeight: 25 });
    expect(result.received).toEqual([
      { height: 4, amount: "2" },
      { height: 22, amount: "0.5" },
    ]);
    expect(result.summary).toMatchObject({ scanHeight: 23, spendable: "2.5", spendableAtomic: "2500000", coins: 2 });
    // The new store is saved at once, then after every window.
    expect(storage.saves).toEqual([TAG, TAG, TAG, TAG]);
    // The store is keyed by the account too: the wallet hands storage its receive address.
    expect([...storage.accounts]).toEqual([await wallet.address()]);
    expect(storage.scanHeight(TAG)).toBe(23);

    // Nothing new: a second sync reads no page.
    node.requests = [];
    await wallet.sync();
    expect(searches(node)).toEqual([]);
  });

  it("reads every page of a window", async () => {
    const { node, wallet } = await setup({ syncWindowBlocks: 100 });
    node.txs = Array.from({ length: 12 }, (_, i) => ({ height: i + 1, to: ALICE, amount: 1_000_000 }));
    const result = await wallet.sync();
    expect(searches(node)).toEqual(["/tx_search?from=1&to=23&page=1", "/tx_search?from=1&to=23&page=2"]);
    expect(result.summary.coins).toBe(12);
  });

  it("keeps the whole blocks read before a failed page, then resumes there", async () => {
    const { node, storage, wallet, module } = await setup({ syncWindowBlocks: 100 });
    node.txs = Array.from({ length: 15 }, (_, i) => ({ height: i < 10 ? 3 + i : 18, to: ALICE, amount: 1_000_000 }));
    node.queue("page=2", () => new Response("", { status: 500 }));

    await expect(wallet.sync()).rejects.toMatchObject({ kind: "http", status: 500 });
    // Page 1 ended at height 12, which may continue on page 2: the store stops at 11.
    expect(storage.scanHeight(TAG)).toBe(11);
    expect(module.sessions[0]!.calls).toContain("scanCommit(11,partial)");

    // A new wallet on the same storage resumes from 12.
    const again = await ZcryptWallet.open(
      new Bridge(module),
      { mnemonic: PHRASE },
      { node: { url: "https://rpc.example", fetch: node.fetch }, storage },
    );
    node.requests = [];
    const result = await again.sync();
    expect(searches(node)[0]).toBe("/tx_search?from=12&to=23&page=1");
    expect(result.summary).toMatchObject({ scanHeight: 23, coins: 15 });
  });

  it("waits out a rate limit in the middle of a sync", async () => {
    const { node, wallet, sleep } = await setup();
    node.queue("from=11", () => new Response("", { status: 429, headers: { "Retry-After": "2" } }));
    await wallet.sync();
    expect(sleep).toHaveBeenCalledExactlyOnceWith(2_000, undefined);
    expect(searches(node).filter((p) => p.includes("from=11"))).toHaveLength(2);
  });

  it("starts a new wallet at the tip, and never moves a saved store back", async () => {
    const { node, storage, wallet, session } = await setup({ birthHeight: "tip" });
    await wallet.sync();
    // The tip less the margin (10): blocks the node had not indexed yet are read too.
    expect(session.calls[0]).toBe("openStore(new@15)");
    expect(searches(node)).toEqual(["/tx_search?from=15&to=23&page=1"]);
    expect(storage.scanHeight(TAG)).toBe(23);

    const restored = await setup({ birthHeight: 20 });
    restored.storage.stores.set(TAG, storage.stores.get(TAG)!);
    await restored.wallet.sync();
    expect(restored.session.calls[0]).toBe("openStore(saved)");
  });

  it("scans earlier when the first sync of a new wallet came after a payment", async () => {
    const { node, storage, wallet, session } = await setup({ birthHeight: "tip" });
    // The address is shown and paid before any sync succeeds.
    await wallet.address();
    node.queue("/status", () => new Response("", { status: 400 }));
    await expect(wallet.sync()).rejects.toMatchObject({ kind: "http", status: 400 });
    node.tip = 200;
    node.txs = [{ height: 50, to: ALICE, amount: 3_000_000 }];

    const first = await wallet.sync();
    expect(session.calls).toContain("openStore(new@190)");
    expect(first.summary).toMatchObject({ birthday: 190, coins: 0, spendable: "0", earlierUnscanned: true });
    expect(storage.scanHeight(TAG)).toBe(198);

    // The payment lies before the store's first block: the wallet can scan earlier, and finds it.
    const offers = await wallet.restartOffers();
    expect(offers).toEqual([{ birthday: "genesis", height: 1 }]);
    const again = await wallet.restart(offers[0]!.birthday);
    expect(again.received).toEqual([{ height: 50, amount: "3" }]);
    expect(again.summary).toMatchObject({
      birthday: 1,
      coins: 1,
      spendable: "3",
      scanHeight: 198,
      earlierUnscanned: false,
    });
    expect(storage.scanHeight(TAG)).toBe(198);
    await expect(wallet.restartOffers()).resolves.toEqual([]);
  });

  it("flags a store that starts above block 1, and not one that scans from genesis", async () => {
    const late = await setup({ birthHeight: 100 });
    await expect(late.wallet.sync().then((r) => r.summary)).resolves.toMatchObject({ earlierUnscanned: true });
    const genesis = await setup();
    await expect(genesis.wallet.sync().then((r) => r.summary)).resolves.toMatchObject({ earlierUnscanned: false });
  });

  it("keeps what the wallet sent when it scans again", async () => {
    const { node, wallet } = await setup({ birthHeight: 1 });
    node.txs = Array.from({ length: 6 }, (_, i) => ({ height: i + 1, to: ALICE, amount: 1_000_000 }));
    await wallet.planTransfer(BOB, "1.5");
    await wallet.send();
    const before = (await wallet.summary()).history;
    expect(before.some((h) => h.type === "sent")).toBe(true);
    const again = await wallet.restart("genesis");
    expect(again.summary.history.filter((h) => h.type === "sent")).toEqual(before.filter((h) => h.type === "sent"));
  });

  it("refuses a start that would skip what the store found", async () => {
    const { node, wallet } = await setup({ birthHeight: 100, syncWindowBlocks: 1_000_000 });
    node.tip = 200_000;
    node.txs = [{ height: 100_000, to: ALICE, amount: 1_000_000 }];
    await wallet.sync();
    // A day back starts at 113,590, after the coin in block 100,000.
    await expect(wallet.restart("days:1")).rejects.toMatchObject({ kind: "restart-later" });
    await expect(wallet.restart("soon")).rejects.toMatchObject({ kind: "store" });
  });

  it("clears the question about earlier blocks when the person says there is nothing", async () => {
    const { storage, wallet } = await setup();
    await wallet.sync();
    const stored = JSON.parse(Buffer.from([...storage.stores.values()][0]!).toString());
    stored.earlierUnscanned = true;
    storage.stores.set(TAG, new TextEncoder().encode(JSON.stringify(stored)));
    const restored = await setup();
    restored.storage.stores.set(TAG, storage.stores.get(TAG)!);
    await expect(restored.wallet.summary()).rejects.toMatchObject({ kind: "no-store" });
    await restored.wallet.sync();
    expect((await restored.wallet.summary()).earlierUnscanned).toBe(true);
    expect((await restored.wallet.confirmNothingEarlier()).earlierUnscanned).toBe(false);
  });

  it("opens the store of another chain generation when the node changes", async () => {
    const { node, storage, wallet } = await setup();
    await wallet.sync();
    node.genesis = "CD".repeat(32);
    const result = await wallet.sync();
    expect(result.node.chainTag).toBe(`${CHAIN_ID}:${"CD".repeat(32)}`);
    expect([...storage.stores.keys()]).toEqual([TAG, `${CHAIN_ID}:${"CD".repeat(32)}`]);
  });

  it("runs calls one after another", async () => {
    const { wallet, session } = await setup();
    await Promise.all([wallet.sync(), wallet.sync(), wallet.summary()]);
    const begins = session.calls.filter((c) => c === "scanBegin").length;
    expect(begins).toBe(3);
    // Each pass commits before the next begins.
    const order = session.calls.filter((c) => c === "scanBegin" || c.startsWith("scanCommit"));
    expect(order.every((c, i) => (i % 2 === 0 ? c === "scanBegin" : c.startsWith("scanCommit")))).toBe(true);
  });
});

describe("send", () => {
  it("plans after a sync, then fetches the tree, proves, saves, broadcasts and records", async () => {
    const { node, storage, wallet, session } = await setup();
    node.txs = Array.from({ length: 6 }, (_, i) => ({ height: i + 1, to: ALICE, amount: 1_000_000 }));
    const plan = await wallet.planTransfer(BOB, "1.5");
    expect(plan).toMatchObject({ amount: "1.5", fee: "0.01", change: "4.49" });

    const phases: string[] = [];
    storage.saves = [];
    const accepted = await wallet.send({ onPhase: (p) => phases.push(p) });
    expect(accepted).toEqual({ hash: "C0FFEE", height: 26 });
    expect(phases).toEqual(["tree", "proving", "broadcasting"]);
    // Six leaves in pages of four: 4, then 2 (a short page ends it).
    expect(session.calls).toContain("prove(leaves=6)");
    const broadcast = node.requests.find((r) => r.method === "POST")!;
    expect(JSON.parse(broadcast.body!)).toMatchObject({ method: "broadcast_tx_commit" });
    expect(storage.saves).toEqual([TAG, TAG]);
    await expect(wallet.summary()).resolves.toMatchObject({ spendable: "4.49" });
  });

  it("refuses what the core refuses, with its kind", async () => {
    const { node, wallet } = await setup();
    await expect(wallet.send()).rejects.toMatchObject({ kind: "no-store" });
    await expect(wallet.planTransfer(BOB, "1.0000001")).rejects.toMatchObject({ kind: "amount" });
    node.txs = [{ height: 3, to: ALICE, amount: 1_000_000 }];
    await expect(wallet.planTransfer(BOB, "1")).rejects.toMatchObject({ kind: "insufficient-funds" });
    await expect(wallet.send()).rejects.toMatchObject({ kind: "no-plan" });
  });

  it("keeps the store saved after the proof when the node refuses the transfer", async () => {
    const { node, storage, wallet } = await setup();
    node.txs = [{ height: 3, to: ALICE, amount: 5_000_000 }];
    await wallet.planTransfer(BOB, "1");
    node.broadcastAnswer = () =>
      json({ result: { check_tx: { code: 5, log: "double-spend" }, tx_result: { code: 0 }, hash: "AA", height: "0" } });
    storage.saves = [];
    const err = await wallet.send().catch((e: unknown) => e);
    expect(isZcryptError(err, "node-refused")).toBe(true);
    expect((err as Error).message).toContain("double-spend");
    expect(storage.saves).toEqual([TAG]);
  });

  it("does not retry a broadcast the node may have seen", async () => {
    const { node, wallet } = await setup();
    node.txs = [{ height: 3, to: ALICE, amount: 5_000_000 }];
    await wallet.planTransfer(BOB, "1");
    node.broadcastAnswer = () => new Response("", { status: 502 });
    await expect(wallet.send()).rejects.toMatchObject({ kind: "http", status: 502 });
    expect(node.requests.filter((r) => r.method === "POST")).toHaveLength(1);
  });
});

describe("close", () => {
  it("wipes the session: later calls fail closed", async () => {
    const { wallet } = await setup();
    await wallet.sync();
    await wallet.close();
    await expect(wallet.address()).rejects.toMatchObject({ kind: "closed" });
    await expect(wallet.sync()).rejects.toMatchObject({ kind: "closed" });
  });
});

describe("Bridge", () => {
  it("parses the stateless helpers' JSON and maps their errors", async () => {
    const bridge = new Bridge(fakeModule());
    await expect(bridge.describeAddress(` ${BOB}\n`)).resolves.toMatchObject({ address: BOB, fingerprint: "AAAA-BBBB-CCCC" });
    await expect(bridge.describeAddress("bc1q")).rejects.toMatchObject({ kind: "address" });
    await expect(bridge.nodePaths()).resolves.toMatchObject({ status: "/status", txSearchPerPage: 10 });
    const bytes = new TextEncoder().encode(
      JSON.stringify({ version: 1, chainTag: TAG, scanHeight: 9, coins: [1_000_000], history: [] }),
    );
    await expect(bridge.storeSummary(bytes)).resolves.toMatchObject({ scanHeight: 9, spendable: "1" });
  });
});
