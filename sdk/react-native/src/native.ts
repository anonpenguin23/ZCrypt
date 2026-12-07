/**
 * The native module as the iOS and Android glue exposes it (`ios/ZcryptModule.swift`,
 * `android/.../ZcryptModule.kt`), and the typed bridge over it. Every native function is an
 * Expo `AsyncFunction`, which runs off the JavaScript thread, so a proof (seconds of CPU) never
 * blocks the UI. Results cross as JSON text and are parsed here; rejections become
 * {@link ZcryptError}s with the kind the Rust core gave them.
 */
import { fromNativeError } from "./errors";
import type { AddressInfo, Accepted, NodeInfo, RestartOffer, StoreSummary, TransferPlan } from "./types";

/** One account's native session (an Expo shared object over the Rust `Session`). */
export interface RawSession {
  openSeed(seed: Uint8Array): Promise<void>;
  openMnemonic(phrase: string, passphrase: string): Promise<void>;
  address(): Promise<string>;
  close(): Promise<void>;
  isOpen(): Promise<boolean>;
  openStore(statusJson: string, chainIdJson: string, saved: Uint8Array | null, birthHeight: number | null): Promise<string>;
  /** The store's bytes, which are UTF-8 JSON, as text (iOS returns no byte arrays). */
  storeJson(): Promise<string>;
  summary(): Promise<string>;
  restartOffers(latestHeight: number): Promise<string>;
  restart(birthday: string, latestHeight: number): Promise<string>;
  confirmNothingEarlier(): Promise<string>;
  scanBegin(): Promise<void>;
  scanAddPage(pageJson: string): Promise<string>;
  scanCommit(coveredTo: number, partial: boolean): Promise<string>;
  leavesCount(): Promise<number>;
  leavesAppend(json: string): Promise<number>;
  leavesStillValid(json: string): Promise<boolean>;
  planTransfer(to: string, amountAtomic: string): Promise<string>;
  discardPlan(): Promise<void>;
  proveTransfer(): Promise<string>;
  recordBroadcast(answerJson: string): Promise<string>;
}

/** The module `ZcryptReactNative` as Expo hands it to JavaScript. */
export interface RawModule {
  /** False on a device whose ABI the library is not built for (32-bit Android). */
  readonly supported: boolean;
  Session: new () => RawSession;
  sdkVersion(): Promise<string>;
  describeAddress(text: string): Promise<string>;
  parseAmount(text: string): Promise<string>;
  formatAmount(atomic: string): Promise<string>;
  fee(): Promise<string>;
  nodePaths(): Promise<string>;
  txSearchPath(from: number, to: number, page: number): Promise<string>;
  leavesPath(from: number): Promise<string>;
  parseLeafPage(json: string): Promise<number>;
  nodeInfo(statusJson: string, chainIdJson: string): Promise<string>;
  storeSummary(store: Uint8Array): Promise<string>;
}

/** The fixed request paths and paging constants of a ZCrypt node. */
export interface NodePaths {
  status: string;
  chainId: string;
  leafPage: string;
  txSearchPerPage: number;
  indexLag: number;
}

export interface PageInfo {
  /** Transactions in the whole height range. */
  total: number;
  /** Transactions in this page. */
  count: number;
  /** The highest height in this page, `null` for an empty page. */
  maxHeight: number | null;
}

export interface ScanOutcome {
  received: { height: number; amount: string }[];
  spent: number;
  height: number;
}

async function call<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    throw fromNativeError(err);
  }
}

async function json<T>(run: () => Promise<string>): Promise<T> {
  return JSON.parse(await call(run)) as T;
}

/** A typed native session. */
export class Session {
  constructor(private readonly raw: RawSession) {}

  openSeed = (seed: Uint8Array) => call(() => this.raw.openSeed(seed));
  openMnemonic = (phrase: string, passphrase: string) => call(() => this.raw.openMnemonic(phrase, passphrase));
  address = () => call(() => this.raw.address());
  close = () => call(() => this.raw.close());
  isOpen = () => call(() => this.raw.isOpen());
  openStore = (status: string, chainId: string, saved: Uint8Array | null, birthHeight: number | null) =>
    json<NodeInfo>(() => this.raw.openStore(status, chainId, saved, birthHeight));
  storeBytes = async () => new TextEncoder().encode(await call(() => this.raw.storeJson()));
  summary = () => json<StoreSummary>(() => this.raw.summary());
  restartOffers = (latestHeight: number) => json<RestartOffer[]>(() => this.raw.restartOffers(latestHeight));
  restart = (birthday: string, latestHeight: number) =>
    json<StoreSummary>(() => this.raw.restart(birthday, latestHeight));
  confirmNothingEarlier = () => json<StoreSummary>(() => this.raw.confirmNothingEarlier());
  scanBegin = () => call(() => this.raw.scanBegin());
  scanAddPage = (page: string) => json<PageInfo>(() => this.raw.scanAddPage(page));
  scanCommit = (coveredTo: number, partial: boolean) => json<ScanOutcome>(() => this.raw.scanCommit(coveredTo, partial));
  leavesCount = () => call(() => this.raw.leavesCount());
  leavesAppend = (reply: string) => call(() => this.raw.leavesAppend(reply));
  leavesStillValid = (reply: string) => call(() => this.raw.leavesStillValid(reply));
  planTransfer = (to: string, amountAtomic: string) => json<TransferPlan>(() => this.raw.planTransfer(to, amountAtomic));
  discardPlan = () => call(() => this.raw.discardPlan());
  proveTransfer = () => call(() => this.raw.proveTransfer());
  recordBroadcast = (answer: string) => json<Accepted>(() => this.raw.recordBroadcast(answer));
}

/** The typed module: stateless helpers, and new sessions. */
export class Bridge {
  constructor(private readonly raw: RawModule) {}

  get supported(): boolean {
    return this.raw.supported;
  }

  newSession = () => new Session(new this.raw.Session());
  sdkVersion = () => call(() => this.raw.sdkVersion());
  describeAddress = (text: string) => json<AddressInfo>(() => this.raw.describeAddress(text));
  parseAmount = (text: string) => call(() => this.raw.parseAmount(text));
  formatAmount = (atomic: string) => call(() => this.raw.formatAmount(atomic));
  fee = () => call(() => this.raw.fee());
  nodePaths = () => json<NodePaths>(() => this.raw.nodePaths());
  txSearchPath = (from: number, to: number, page: number) => call(() => this.raw.txSearchPath(from, to, page));
  leavesPath = (from: number) => call(() => this.raw.leavesPath(from));
  parseLeafPage = (reply: string) => call(() => this.raw.parseLeafPage(reply));
  nodeInfo = (status: string, chainId: string) => json<NodeInfo>(() => this.raw.nodeInfo(status, chainId));
  storeSummary = (store: Uint8Array) => json<StoreSummary>(() => this.raw.storeSummary(store));
}
