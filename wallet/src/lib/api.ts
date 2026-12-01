import { invoke } from "@tauri-apps/api/core";

interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
}

/** Invoke a Tauri command, unwrapping the `ApiResponse<T>` envelope. */
export async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const res = await invoke<ApiResponse<T>>(cmd, args);
  if (!res.success) throw new Error(res.error || "command failed");
  return res.data as T;
}

/** 1 ZCRYPT = 1,000,000 atomic base units (6 decimals) — the protocol's atomic unit.
 *  Multi-limb values let a single coin hold up to 2^52-1 base units, so per-coin
 *  caps are no longer a concern. Shielded assets carry their own decimals (zBTC = 8). */
export const BASE = 1_000_000;
export const ZCRYPT_DECIMALS = 6;

/** Format `base` units of an asset with `decimals` decimal places (default ZCRYPT). */
export const fmtAsset = (base: number, decimals = ZCRYPT_DECIMALS): string =>
  (base / Math.pow(10, decimals)).toLocaleString(undefined, { maximumFractionDigits: decimals });

/**
 * Bring a typed amount into the plain `digits.digits` form the parser expects. The iOS
 * decimal keypad inserts the REGION's separator, so a phone set to a European region
 * types "0,5" (and an Arabic-region one "0٫5"); some keyboards also pad with a no-break
 * space. A lone comma with no dot is the decimal separator; when both appear, the last
 * one is the decimal separator and the other is thousands grouping.
 */
export function normalizeAmount(amount: string): string {
  let s = amount.replace(/[\s\u00a0\u202f'_]/g, "").replace(/[\u066b\u2396]/g, ".");
  const dot = s.lastIndexOf(".");
  const comma = s.lastIndexOf(",");
  const grouped = (sep: string) => new RegExp(`^\\d{1,3}(\\${sep}\\d{3})+$`);
  if (comma >= 0 && dot < 0) {
    if (grouped(",").test(s)) s = s.replace(/,/g, "");
    else if (s.split(",").length === 2) s = s.replace(",", ".");
  } else if (comma >= 0 && dot >= 0) {
    const [whole, frac, sep] = comma > dot ? [s.slice(0, comma), s.slice(comma + 1), "."] : [s.slice(0, dot), s.slice(dot + 1), ","];
    if (grouped(sep).test(whole)) s = `${whole.replace(/[.,]/g, "")}.${frac}`;
  }
  return s;
}

/**
 * Parse a decimal amount string into integer base units without IEEE float.
 * Accepts "1", "1.5", ".5", "0.00000001". Rejects scientific notation and empty.
 */
export function toBaseAsset(amount: string, decimals = ZCRYPT_DECIMALS): number {
  const s = normalizeAmount(amount);
  if (!s || !/^\d*\.?\d+$/.test(s)) {
    throw new Error(`invalid amount: ${amount}`);
  }
  const neg = s.startsWith("-");
  if (neg) throw new Error("amount must be non-negative");
  const [wholePart, fracPart = ""] = s.split(".");
  if (fracPart.length > decimals) {
    throw new Error(`too many decimal places (max ${decimals})`);
  }
  const whole = wholePart === "" ? "0" : wholePart;
  const frac = fracPart.padEnd(decimals, "0");
  // BigInt for intermediate so we don't lose precision near 2^53.
  const base = BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac || "0");
  if (base > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("amount too large for safe integer transport");
  }
  return Number(base);
}

// ZCRYPT-specific convenience wrappers (unchanged call sites keep working).
export const fmt = (base: number): string => fmtAsset(base, ZCRYPT_DECIMALS);
export const toBase = (zcrypt: string): number => toBaseAsset(zcrypt, ZCRYPT_DECIMALS);

/** A shielded asset the wallet holds (from `held_assets`). `asset_id` is a STRING — it's
 *  a hash-derived u64 that exceeds JS's 2^53 safe-integer range, so it must never be a
 *  JS number (that silently corrupts the low digits and breaks sends). */
/** What each whitelisted ticker is pegged to, for the portfolio rows. Unknown tickers fall back to the ticker itself. */
export const WHITELIST_NAMES: Record<string, string> = {
  ZBTC: "Bitcoin",
  ZETH: "Ether",
  ZSOL: "Solana",
  ZBNB: "BNB",
  ZTON: "Toncoin",
  ZDAI: "Dai",
  ZUSDT: "Tether",
  ZGOLD: "Gold",
};
export const whitelistName = (ticker: string) => WHITELIST_NAMES[ticker.toUpperCase()] ?? ticker;
/** Case-insensitive, like tickers on the chain. */
export const isWhitelisted = (ticker: string, list: string[]) => list.some((t) => t.toUpperCase() === ticker.toUpperCase());

export interface HeldAsset {
  asset_id: string;
  ticker: string;
  decimals: number;
  balance: number;
  /** Part of the balance received on a stealth address that a restore from the recovery
   *  phrase would not find yet. The wallet moves it on its own when it can pay the fee. */
  unbacked?: number;
}

/** The line shown under an asset while part of it is not restorable from the phrase. */
export function unbackedNote(a: HeldAsset, hasZcrypt: boolean): string {
  if (!a.unbacked) return "";
  const part = a.unbacked < a.balance ? `${fmtAsset(a.unbacked, a.decimals)} ` : "";
  if (a.asset_id === "0") return `${part}not yet backed up by your phrase`;
  return hasZcrypt
    ? `${part}not yet backed up by your phrase · backing up on the next sync`
    : `${part}not yet backed up by your phrase · needs 0.01 ZCRYPT, then it backs up on its own`;
}

export const trunc = (a: string, head = 18, tail = 8): string =>
  a.length > head + tail + 1 ? `${a.slice(0, head)}…${a.slice(-tail)}` : a;

export async function copy(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}

/**
 * Copy a SECRET (recovery phrase, bearer coin, stealth note). The clipboard is cleared
 * after `clearMs` if it still holds the text; if the clipboard cannot be read back it is
 * cleared unconditionally (security over convenience).
 */
let lastSecret: string | null = null;

export async function copySensitive(text: string, clearMs = 60_000): Promise<void> {
  await navigator.clipboard.writeText(text);
  lastSecret = text;
  setTimeout(async () => {
    await clearIfStillHolds(text);
  }, clearMs);
}

async function clearIfStillHolds(text: string): Promise<void> {
  try {
    const cur = await navigator.clipboard.readText();
    if (cur === text) await navigator.clipboard.writeText("");
  } catch {
    try {
      await navigator.clipboard.writeText("");
    } catch {
      /* clipboard unavailable */
    }
  }
  if (lastSecret === text) lastSecret = null;
}

/**
 * Clear the clipboard NOW if it still holds the last secret copied. Called when the wallet
 * locks or the window closes, so a lock inside the 60 s window does not leave a recovery
 * phrase or bearer coin behind.
 */
export async function clearSensitiveClipboard(): Promise<void> {
  if (lastSecret === null) return;
  await clearIfStillHolds(lastSecret);
}

/** Save `content` to a real file (Downloads) via the backend; returns its path. */
export async function saveFile(filename: string, content: string): Promise<string> {
  return call<string>("save_export", { filename, content });
}

/** Open a URL / file path with the OS default handler (reveal an exported file). */
export async function openExternal(target: string): Promise<void> {
  await call<boolean>("open_external", { target });
}

/** Random export name, e.g. `zcrypt-bearer-k3m9qx2a.zcrypt`. Eight letters or digits. */
export function coinFileName(kind: "bearer" | "note"): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let id = "";
  for (const b of bytes) id += alphabet[b % alphabet.length];
  return kind === "note" ? `zcrypt-note-${id}.zcrypt` : `zcrypt-bearer-${id}.zcrypt`;
}

export type ShareChannel = "whatsapp" | "telegram" | "email";

export const SHARE_CHANNELS: { id: ShareChannel; label: string }[] = [
  { id: "whatsapp", label: "WhatsApp" },
  { id: "telegram", label: "Telegram" },
  { id: "email", label: "Email" },
];

/** https and mailto only. `open_external` refuses custom schemes such as whatsapp://. */
export function shareLink(channel: ShareChannel, text: string, subject: string): string {
  const body = encodeURIComponent(text);
  if (channel === "whatsapp") return `https://api.whatsapp.com/send?text=${body}`;
  if (channel === "telegram") return `https://t.me/share/url?text=${body}`;
  return `mailto:?subject=${encodeURIComponent(subject)}&body=${body}`;
}

/** Save a coin file. If that name is already in Downloads, try one new random name. */
export async function saveCoinFile(filename: string, content: string): Promise<string> {
  try {
    return await saveFile(filename, content);
  } catch (e) {
    if (!/already exists/i.test(String(e))) throw e;
    const kind = filename.startsWith("zcrypt-note-") ? "note" : "bearer";
    return await saveFile(coinFileName(kind), content);
  }
}

/** Drop a saved coin from the wallet's unsaved list. The file on disk is the copy. */
export async function dismissSavedSecret(content: string): Promise<void> {
  const secrets = await call<{ id: number; secret: string }[]>("list_pending_secrets");
  const hits = secrets.filter((s) => s.secret === content);
  for (const s of hits) await call("dismiss_pending_secret", { id: s.id });
}

/**
 * Hand a coin file to WhatsApp, Telegram, or email.
 *
 * For WhatsApp and Telegram the coin is sent as a file: it is saved first and the
 * message only names it, so the user attaches the file inside the chat app and the coin
 * text stays out of the share link. Email opens the local mail client (mailto), so it may carry the
 * text when it fits; a truncated link would be a dead coin, so a longer file is saved
 * and named the same way.
 */
const SHARE_URL_MAX = 7500;

export async function openCoinShare(
  channel: ShareChannel,
  content: string,
  filename: string,
  subject: string,
): Promise<void> {
  if (channel === "email") {
    const direct = shareLink(channel, content, subject);
    if (direct.length <= SHARE_URL_MAX) {
      await openExternal(direct);
      return;
    }
  }
  const path = await saveCoinFile(filename, content);
  const name = path.split(/[/\\]/).pop() || filename;
  await openExternal(
    shareLink(channel, `Attach ${name} from Downloads. That file is the ZCrypt payment.`, subject),
  );
}

/** The event the backend sends when it locks the wallet on its own (auto-lock). */
export const LOCKED_EVENT = "zcrypt-locked";

/** Tell the backend the owner is at the wallet. The desktop auto-lock counts from the last call. */
export const noteActivity = () => call<boolean>("note_activity");

/**
 * Tell the backend the app went to the background (`hidden`) or came back. Coming back
 * applies the auto-lock to the time away; the answer is whether the wallet is locked now.
 */
export const appVisibility = (hidden: boolean) => call<boolean>("app_visibility", { hidden });

/** The validator's node setup line (its signing key). Asks for the wallet password every time. */
export const validatorNodeKey = (password: string) => call<string>("validator_node_key", { password });

/** The status line of the automatic first reward claim (part of `wallet_health`). */
export interface RewardNotice {
  text: string;
  /** A claim was held back to protect the balance. */
  warn: boolean;
}

/** A payment command on a phone answers with this prefix when it has no fresh confirmation. */
export const needsConfirm = (e: unknown) => /^confirm:/.test(String(e instanceof Error ? e.message : e));

/**
 * The token bridge (USDT on Ethereum in, zUSDT out, and back; other tokens the same way).
 * Amounts are base units of the coin, with `decimals` decimals.
 */
export interface UsdtToken {
  /** The coin on ZCrypt, e.g. "zUSDT". */
  ticker: string;
  /** The token on Ethereum, e.g. "USDT". */
  symbol: string;
}
export interface UsdtInfo {
  available: boolean;
  reason: string;
  /** Every token this wallet offers. The rest describes the one asked for. */
  tokens: UsdtToken[];
  ticker: string;
  symbol: string;
  decimals: number;
  asset_id: string;
  min_amount: number;
  mint_fee: number;
  redeem_fee: number;
  balance: number;
  /** The Ethereum network the bridge is on (1 is mainnet). */
  eth_chain_id?: number;
}
/** The page of one Ethereum transaction on Etherscan, or "" on a network it does not cover. */
export function etherscanTx(tx: string, chainId?: number): string {
  const hex = tx.replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) return "";
  const host = chainId === 1 ? "etherscan.io" : chainId === 11155111 ? "sepolia.etherscan.io" : "";
  return host ? `https://${host}/tx/0x${hex}` : "";
}
export interface UsdtDepositSeen {
  tx: string;
  log_index: number;
  ticker: string;
  symbol: string;
  value: number;
  block: number;
  /**
   * "confirming" (on Ethereum, not final yet), "final" (final, the bridge has not picked it
   * up yet), "seen" (the bridge is minting the coin), "minted", or "too_small" (below the
   * smallest deposit: it will not arrive).
   */
  status: string;
  note: string;
  /** For "confirming": about how many seconds until Ethereum makes it final. */
  eta_secs?: number;
}

/** The stage of a deposit, for both wallet shells: 1 to 3 of 3, or 0 for one that will not arrive. */
export function usdtDepositStage(x: UsdtDepositSeen, coin: string): { step: number; title: string; detail: string } {
  switch (x.status) {
    case "minted":
      return { step: 3, title: "Arrived", detail: "In this wallet" };
    case "seen":
    case "final":
      return { step: 2, title: `Minting ${coin}`, detail: "Final on Ethereum. The coin is being made on ZCrypt" };
    case "too_small":
      return { step: 0, title: "Too small", detail: "Below the smallest deposit. It will not arrive" };
    default: {
      const mins = Math.max(1, Math.ceil((x.eta_secs ?? 900) / 60));
      return { step: 1, title: "Seen on Ethereum", detail: `Waiting for Ethereum to make it final, about ${mins} min` };
    }
  }
}
export interface UsdtDeposit {
  address: string;
  watching: number;
  sidecars: number;
  deposits: UsdtDepositSeen[];
  /** The newest final Ethereum block, when known: a payment's age is counted from it. */
  finalized_block?: number | null;
}
export interface UsdtRedeem {
  index: number;
  amount: number;
  receive: number;
  to: string;
  /** "burning" | "waiting" | "locked" | "collecting" | "paid" | "released" | "refunded" */
  status: string;
  note: string;
  escrow: string;
  timeout_height: number;
  started_at: number;
  done: boolean;
  ticker: string;
  symbol: string;
  decimals: number;
  /** The Ethereum transaction that paid it out (64 hex), or "" while it is not known. */
  eth_tx?: string;
  /** The Ethereum transaction that set the payout aside at the vault (64 hex), or "". */
  eth_lock_tx?: string;
  /** Paid, and its Ethereum transaction is still being looked for. */
  eth_tx_pending?: boolean;
}
export const usdtInfo = (token?: string) => call<UsdtInfo>("usdt_info", { token: token ?? null });
export const usdtDepositAddress = () => call<UsdtDeposit>("usdt_deposit_address");
export const usdtRedeem = (amount: string, to: string, token?: string) => call<UsdtRedeem>("usdt_redeem", { amount, to, token: token ?? null });
export const usdtRedeems = () => call<UsdtRedeem[]>("usdt_redeems");
export const usdtRedeemProgress = () => call<UsdtRedeem[]>("usdt_redeem_progress");
