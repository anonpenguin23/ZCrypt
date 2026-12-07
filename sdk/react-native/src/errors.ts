/**
 * The SDK's one error type. `kind` is stable and meant for code to branch on; `message` is for
 * people and may change between versions.
 */

/** Kinds that come from the Rust core (`zcrypt-wallet-core`'s `Error::kind`). */
export type ZcryptCoreErrorKind =
  | "mnemonic"
  | "address"
  | "amount"
  | "node"
  | "node-refused"
  | "chain-mismatch"
  | "account-mismatch"
  | "restart-later"
  | "store"
  | "insufficient-funds"
  | "needs-consolidation"
  | "coin-not-on-chain"
  | "prove"
  | "bind-check";

/** Kinds of the native session (`rust/src/lib.rs`). */
export type ZcryptSessionErrorKind = "closed" | "no-store" | "no-plan" | "no-proved" | "seed" | "input";

/** Kinds of the JavaScript layer: the HTTP to the node and the platform. */
export type ZcryptTransportErrorKind =
  | "url"
  | "network"
  | "timeout"
  | "aborted"
  | "http"
  | "rate-limited"
  | "unsupported";

export type ZcryptErrorKind = ZcryptCoreErrorKind | ZcryptSessionErrorKind | ZcryptTransportErrorKind;

const NATIVE_KINDS: ReadonlySet<string> = new Set<ZcryptCoreErrorKind | ZcryptSessionErrorKind>([
  "mnemonic",
  "address",
  "amount",
  "node",
  "node-refused",
  "chain-mismatch",
  "account-mismatch",
  "restart-later",
  "store",
  "insufficient-funds",
  "needs-consolidation",
  "coin-not-on-chain",
  "prove",
  "bind-check",
  "closed",
  "no-store",
  "no-plan",
  "no-proved",
  "seed",
  "input",
]);

/** The code prefix the iOS and Android module reject with: `ERR_ZCRYPT_<KIND>`. */
const NATIVE_CODE_PREFIX = "ERR_ZCRYPT_";

export interface ZcryptErrorDetails {
  /** HTTP status, for `http` and `rate-limited`. */
  status?: number;
  /** How long the node asked to wait, for `rate-limited`. */
  retryAfterMs?: number;
  cause?: unknown;
}

export class ZcryptError extends Error {
  readonly kind: ZcryptErrorKind;
  readonly status?: number;
  readonly retryAfterMs?: number;

  constructor(kind: ZcryptErrorKind, message: string, details: ZcryptErrorDetails = {}) {
    super(message, details.cause === undefined ? undefined : { cause: details.cause });
    this.name = "ZcryptError";
    this.kind = kind;
    this.status = details.status;
    this.retryAfterMs = details.retryAfterMs;
  }
}

/** Whether `err` is a {@link ZcryptError}, optionally of one kind. */
export function isZcryptError(err: unknown, kind?: ZcryptErrorKind): err is ZcryptError {
  return err instanceof ZcryptError && (kind === undefined || err.kind === kind);
}

/**
 * The native module's rejection as a {@link ZcryptError}. A rejection that is not one of the
 * module's own (a bug in the glue, a crash turned into an error) is passed through unchanged.
 */
export function fromNativeError(err: unknown): unknown {
  const code = (err as { code?: unknown } | null)?.code;
  if (typeof code !== "string" || !code.startsWith(NATIVE_CODE_PREFIX)) return err;
  const kind = code.slice(NATIVE_CODE_PREFIX.length).toLowerCase().replaceAll("_", "-");
  if (!NATIVE_KINDS.has(kind)) return err;
  const message = err instanceof Error ? err.message : String(err);
  return new ZcryptError(kind as ZcryptErrorKind, message, { cause: err });
}
