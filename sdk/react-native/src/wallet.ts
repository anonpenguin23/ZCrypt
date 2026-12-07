/**
 * A ZCrypt account: sync from a node, plan, prove, broadcast. The cryptography runs in Rust (one
 * native session per wallet); this class does the I/O around it in the order the core's README
 * gives ("Sync and send, in order"), and hands the coin store to the app's storage after every
 * step that changes it, so an interrupted sync resumes where it stopped.
 *
 * UNAUDITED: ZCrypt's circuit and note encryption have had no external audit. Say so in the UI
 * where money moves.
 */
import { ZcryptError } from "./errors";
import type { Bridge, NodePaths, Session } from "./native";
import { NodeClient, type NodeClientOptions } from "./node";
import type {
  Accepted,
  NodeInfo,
  RestartOffer,
  SendPhase,
  StoreSummary,
  SyncProgress,
  SyncResult,
  TransferPlan,
} from "./types";

/**
 * Where the app keeps coin stores: one per chain generation (`chainTag`). The bytes hold no spend
 * secret but do hold values and blinds: keep them encrypted at rest (for example
 * expo-secure-store for the key, and the bytes encrypted with it).
 */
export interface StoreStorage {
  /** `account` is the wallet's receive address: key the store by it as well as by `chainTag`. */
  load(chainTag: string, account: string): Promise<Uint8Array | null>;
  save(chainTag: string, account: string, bytes: Uint8Array): Promise<void>;
}

/** The account to open: a recovery phrase, or its 64-byte BIP-39 seed. */
export type AccountSource = { mnemonic: string; passphrase?: string } | { seed: Uint8Array };

export interface WalletOptions {
  /** The node: a URL with client options, or a client the app built. */
  node: NodeClientOptions | NodeClient;
  storage: StoreStorage;
  /**
   * Where a store this wallet has never saved starts scanning: a height, `"tip"`, or genesis
   * when unset (a restored phrase, which must find every coin).
   *
   * `"tip"` means the node's tip at the first successful sync, less `birthMargin` blocks. A wallet
   * can be paid as soon as its address is shown, and that sync may come later (offline, the
   * node down, the app closed), so an app that shows the address first should record
   * `(await wallet.nodeInfo()).latestHeight - birthMargin` when it creates the wallet and pass
   * that number. A payment before the store's first block is not lost: `summary.earlierUnscanned`
   * and {@link ZcryptWallet.restartOffers} scan earlier.
   */
  birthHeight?: number | "tip";
  /** Blocks one sync window covers: one scan and one save. Default 10,000. */
  syncWindowBlocks?: number;
}

export interface SyncOptions {
  onProgress?: (progress: SyncProgress) => void;
  signal?: AbortSignal;
}

export interface SendOptions {
  onPhase?: (phase: SendPhase) => void;
  signal?: AbortSignal;
}

const DEFAULT_SYNC_WINDOW_BLOCKS = 10_000;

export class ZcryptWallet {
  /** The node this wallet reads and broadcasts through. */
  readonly node: NodeClient;
  private readonly storage: StoreStorage;
  private readonly birthHeight?: number | "tip";
  private readonly windowBlocks: number;
  /** The chain generation of the store open in the session; `null` before the first sync. */
  private chainTag: string | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly bridge: Bridge,
    private readonly session: Session,
    private readonly paths: NodePaths,
    options: WalletOptions,
  ) {
    this.node = options.node instanceof NodeClient ? options.node : new NodeClient(options.node);
    this.storage = options.storage;
    this.birthHeight = options.birthHeight;
    this.windowBlocks = options.syncWindowBlocks ?? DEFAULT_SYNC_WINDOW_BLOCKS;
    if (!Number.isInteger(this.windowBlocks) || this.windowBlocks < 1) {
      throw new ZcryptError("input", `syncWindowBlocks must be a positive integer, got ${this.windowBlocks}`);
    }
  }

  /** Opens the account's native session. Nothing is fetched until the first sync. */
  static async open(bridge: Bridge, source: AccountSource, options: WalletOptions): Promise<ZcryptWallet> {
    if (!bridge.supported) {
      throw new ZcryptError("unsupported", "ZCrypt's native library is not built for this device (32-bit Android)");
    }
    const session = bridge.newSession();
    if ("seed" in source) await session.openSeed(source.seed);
    else await session.openMnemonic(source.mnemonic, source.passphrase ?? "");
    return new ZcryptWallet(bridge, session, await bridge.nodePaths(), options);
  }

  /** The reusable receive address, `zc1…` (2,008 characters). */
  address(): Promise<string> {
    return this.session.address();
  }

  /** What the node serves now. */
  async nodeInfo(signal?: AbortSignal): Promise<NodeInfo> {
    const { status, chainId } = await this.readNode(signal);
    return this.bridge.nodeInfo(status, chainId);
  }

  /**
   * Brings the store up to the node's tip, less the blocks it may not have indexed yet, one
   * window at a time. The store is saved after each window; a page that fails keeps the whole
   * blocks read before it, then the failure is thrown.
   */
  sync(options: SyncOptions = {}): Promise<SyncResult> {
    return this.exclusive(async () => {
      const synced = await this.syncLocked(options);
      return { ...synced, summary: await this.session.summary() };
    });
  }

  /** The open store's balance and history, as of the last sync. */
  summary(): Promise<StoreSummary> {
    return this.exclusive(() => this.session.summary());
  }

  /**
   * Syncs, then plans sending `amount` (ZCRYPT text, `"1.25"`) to `to`. The plan stays in the
   * native session: {@link send} proves exactly what this returned, which is what the person
   * must see and approve.
   */
  planTransfer(to: string, amount: string, options: SyncOptions = {}): Promise<TransferPlan> {
    return this.exclusive(async () => {
      const atomic = await this.bridge.parseAmount(amount);
      await this.syncLocked(options);
      return this.session.planTransfer(to, atomic);
    });
  }

  /** Forgets the plan under review (the person went back). */
  discardPlan(): Promise<void> {
    return this.exclusive(() => this.session.discardPlan());
  }

  /**
   * Proves and broadcasts the plan the person approved. The store is saved after the proof (it
   * took a change key) and after the node's answer. A broadcast that got no answer may still be
   * included: the next sync shows it either way, so it is never sent twice from here.
   */
  send(options: SendOptions = {}): Promise<Accepted> {
    return this.exclusive(async () => {
      const chainTag = this.requireChainTag();
      options.onPhase?.("tree");
      await this.syncLeaves(options.signal);

      options.onPhase?.("proving");
      const body = await this.session.proveTransfer();
      await this.save(chainTag);

      options.onPhase?.("broadcasting");
      const answer = await this.node.broadcast(body, options.signal);
      const accepted = await this.session.recordBroadcast(answer);
      await this.save(chainTag);
      return accepted;
    });
  }

  /**
   * The starts the store can scan again from, nearest first: the last day, week and month, and
   * the first block, only those that keep everything the store knows. Empty when the store
   * already starts at the first block. Opens the store without scanning.
   */
  restartOffers(signal?: AbortSignal): Promise<RestartOffer[]> {
    return this.exclusive(async () => {
      const info = await this.openedStore(signal);
      return this.session.restartOffers(info.latestHeight);
    });
  }

  /**
   * Scans again from `birthday` (one of {@link restartOffers}'s `birthday` values), then syncs.
   * The transfers the store sent and its change keys are kept; its coins are found again by the
   * scan. Refused with kind `restart-later` when the start would skip a block that held
   * something the store knew. The store is saved before the scan, so an interrupted rescan
   * resumes.
   */
  restart(birthday: string, options: SyncOptions = {}): Promise<SyncResult> {
    return this.exclusive(async () => {
      const info = await this.openedStore(options.signal);
      await this.session.restart(birthday, info.latestHeight);
      await this.save(info.chainTag);
      const synced = await this.syncLocked(options);
      return { ...synced, summary: await this.session.summary() };
    });
  }

  /**
   * The person answered that nothing was received before the store's first block: clears
   * `summary.earlierUnscanned`. Opens the store without scanning.
   */
  confirmNothingEarlier(signal?: AbortSignal): Promise<StoreSummary> {
    return this.exclusive(async () => {
      const info = await this.openedStore(signal);
      const summary = await this.session.confirmNothingEarlier();
      await this.save(info.chainTag);
      return summary;
    });
  }

  /** The open store's bytes, for a backup or an export. */
  exportStore(): Promise<Uint8Array> {
    return this.exclusive(() => this.session.storeBytes());
  }

  /** Wipes the keys and everything the session held. The wallet is unusable afterwards. */
  close(): Promise<void> {
    return this.exclusive(async () => {
      this.chainTag = null;
      await this.session.close();
    });
  }

  /** Calls run one after another: one session serves them all. A failure rejects its own call only. */
  private exclusive<T>(run: () => Promise<T>): Promise<T> {
    const next = this.queue.then(run, run);
    this.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async readNode(signal?: AbortSignal): Promise<{ status: string; chainId: string }> {
    const [status, chainId] = await Promise.all([
      this.node.get(this.paths.status, signal),
      this.node.get(this.paths.chainId, signal),
    ]);
    return { status, chainId };
  }

  private requireChainTag(): string {
    if (this.chainTag === null) {
      throw new ZcryptError("no-store", "the wallet has not synced yet: plan the transfer again");
    }
    return this.chainTag;
  }

  private async save(chainTag: string): Promise<void> {
    await this.storage.save(chainTag, await this.session.address(), await this.session.storeBytes());
  }

  /** Opens the saved store of the node's chain, or a new one at the wallet's birth height. */
  private async openStoreFor(info: NodeInfo, status: string, chainId: string): Promise<void> {
    const saved = await this.storage.load(info.chainTag, await this.session.address());
    const birth =
      this.birthHeight === "tip" ? Math.max(info.latestHeight - info.birthMargin, 1) : (this.birthHeight ?? null);
    await this.session.openStore(status, chainId, saved, saved === null ? birth : null);
    this.chainTag = info.chainTag;
    if (saved === null) await this.save(info.chainTag);
  }

  /** The node's current state, with the store of its chain open. */
  private async openedStore(signal?: AbortSignal): Promise<NodeInfo> {
    const { status, chainId } = await this.readNode(signal);
    const info = await this.bridge.nodeInfo(status, chainId);
    if (info.chainTag !== this.chainTag) await this.openStoreFor(info, status, chainId);
    return info;
  }

  private async syncLocked({ onProgress, signal }: SyncOptions): Promise<Omit<SyncResult, "summary">> {
    const { status, chainId } = await this.readNode(signal);
    const info = await this.bridge.nodeInfo(status, chainId);
    if (info.chainTag !== this.chainTag) {
      await this.openStoreFor(info, status, chainId);
    }

    const target = info.latestHeight - info.indexLag;
    const received: SyncResult["received"] = [];
    let from = (await this.session.summary()).scanHeight + 1;
    while (from <= target) {
      const to = Math.min(target, from + this.windowBlocks - 1);
      await this.session.scanBegin();
      try {
        let read = 0;
        for (let page = 1; ; page += 1) {
          const reply = await this.node.get(await this.bridge.txSearchPath(from, to, page), signal);
          const pageInfo = await this.session.scanAddPage(reply);
          read += pageInfo.count;
          if (pageInfo.count === 0 || read >= pageInfo.total) break;
        }
      } catch (err) {
        // Keep what was read: the whole blocks before the failed page.
        const kept = await this.session.scanCommit(to, true);
        received.push(...kept.received);
        await this.save(info.chainTag);
        throw err;
      }
      const scanned = await this.session.scanCommit(to, false);
      received.push(...scanned.received);
      await this.save(info.chainTag);
      onProgress?.({ scannedTo: to, target });
      from = to + 1;
    }
    return { node: info, received };
  }

  /**
   * Grows the session's commitment-tree leaves to the node's: checks the last one held is still
   * the node's (a reset chain drops them all), then pages from the next index until a short page.
   */
  private async syncLeaves(signal?: AbortSignal): Promise<void> {
    const held = await this.session.leavesCount();
    if (held > 0) {
      await this.session.leavesStillValid(await this.node.get(await this.bridge.leavesPath(held - 1), signal));
    }
    const pageSize = await this.bridge.parseLeafPage(await this.node.get(this.paths.leafPage, signal));
    for (;;) {
      const path = await this.bridge.leavesPath(await this.session.leavesCount());
      const added = await this.session.leavesAppend(await this.node.get(path, signal));
      if (added < pageSize) return;
    }
  }
}
