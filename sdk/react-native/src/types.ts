/** What a node serves, read from its `/status` and its application's chain id. */
export interface NodeInfo {
  chainId: string;
  genesisHash: string;
  latestHeight: number;
  /** `chainId:genesisHash`: one chain generation, and the key a coin store is saved under. */
  chainTag: string;
  /** Blocks below the tip a sync leaves for the next pass (the node indexes them late). */
  indexLag: number;
  /** Blocks below the tip a wallet created now starts scanning at, for blocks the node had not indexed. */
  birthMargin: number;
}

/** A start a store can scan again from (`wallet.restart`). */
export interface RestartOffer {
  /** `days:1`, `days:7`, `days:30` or `genesis`: what `wallet.restart` takes. */
  birthday: string;
  /** The first block that scan reads. */
  height: number;
}

export interface AddressInfo {
  /** The canonical `zc1…` address (whitespace removed). */
  address: string;
  kind: string;
  /** First and last characters, for lists. */
  short: string;
  /** `XXXX-XXXX-XXXX`: what two people compare before money moves. */
  fingerprint: string;
}

export type HistoryEntry =
  | { type: "received"; height: number; amount: string; commitment: string }
  | {
      type: "sent";
      height: number;
      amount: string;
      fee: string;
      /** The recipient's short form. */
      to: string;
      fingerprint: string;
      /** CometBFT transaction hash. */
      hash: string;
    };

/** A coin store's balance and history. Amounts are ZCRYPT text (`"1.25"`). */
export interface StoreSummary {
  chainTag: string;
  /** Every block up to this height has been scanned. */
  scanHeight: number;
  /** The first block this store scans. Blocks before it were not read. */
  birthday: number;
  /**
   * Blocks before `birthday` were never scanned and may hold coins of this phrase (a store that
   * started above block 1: a restored phrase, or a wallet whose first sync came late). Ask the person whether to scan earlier
   * (`wallet.restartOffers()`), or confirm there is nothing earlier (`wallet.confirmNothingEarlier()`).
   */
  earlierUnscanned: boolean;
  spendable: string;
  /** The same balance in atomic units (1 ZCRYPT = 1,000,000), as a decimal string. */
  spendableAtomic: string;
  /** Unspent coins. A send spends at most two. */
  coins: number;
  /** Newest first. */
  history: HistoryEntry[];
}

export interface SyncProgress {
  /** The store has scanned every block up to here. */
  scannedTo: number;
  /** The height this sync stops at (the tip less the index lag). */
  target: number;
}

export interface SyncResult {
  node: NodeInfo;
  summary: StoreSummary;
  /** Coins this sync found (payments and change), amounts as ZCRYPT text. */
  received: { height: number; amount: string }[];
}

/** What the person approves before the proof is built. Amounts are ZCRYPT text. */
export interface TransferPlan {
  to: { address: string; short: string; fingerprint: string };
  amount: string;
  fee: string;
  change: string;
  /** Coins spent: one or two. */
  inputs: number;
}

/** Where a send is, for a progress line. */
export type SendPhase = "tree" | "proving" | "broadcasting";

/** The node accepted the transfer and a block included it. */
export interface Accepted {
  hash: string;
  height: number;
}
