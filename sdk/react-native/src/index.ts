/**
 * react-native-zcrypt: private ZCRYPT payments in a React Native app, over the ZCrypt wallet
 * core (`impl/wallet-core`) compiled for iOS and Android.
 *
 * UNAUDITED: ZCrypt's circuit and note encryption have had no external audit.
 */
import { requireOptionalNativeModule } from "expo";

import { ZcryptError } from "./errors";
import { Bridge, type RawModule } from "./native";
import type { AddressInfo, StoreSummary } from "./types";
import { type AccountSource, type WalletOptions, ZcryptWallet } from "./wallet";

export * from "./errors";
export * from "./types";
export { NodeClient, normalizeNodeUrl, parseRetryAfter, type Fetch, type NodeClientOptions } from "./node";
export { ZcryptWallet, type AccountSource, type SendOptions, type StoreStorage, type SyncOptions, type WalletOptions } from "./wallet";

let bridge: Bridge | null | undefined;

function native(): Bridge {
  if (bridge === undefined) {
    const raw = requireOptionalNativeModule<RawModule>("ZcryptReactNative");
    bridge = raw ? new Bridge(raw) : null;
  }
  if (bridge === null) {
    throw new ZcryptError("unsupported", "the ZcryptReactNative native module is not linked (rebuild the app after installing)");
  }
  return bridge;
}

/** Whether this device can run ZCrypt: the module is linked and built for its ABI. */
export function isSupported(): boolean {
  try {
    return native().supported;
  } catch {
    return false;
  }
}

/** Opens an account. See {@link ZcryptWallet}. */
export function openWallet(source: AccountSource, options: WalletOptions): Promise<ZcryptWallet> {
  return ZcryptWallet.open(native(), source, options);
}

/** Checks a typed or pasted `zc1…` address. Rejects with kind `address`. */
export function describeAddress(text: string): Promise<AddressInfo> {
  return native().describeAddress(text);
}

/** ZCRYPT text (`"1.25"`) to atomic units, as a decimal string. Rejects with kind `amount`. */
export function parseAmount(text: string): Promise<string> {
  return native().parseAmount(text);
}

/** Atomic units (a decimal string) to ZCRYPT text. */
export function formatAmount(atomic: string): Promise<string> {
  return native().formatAmount(atomic);
}

/** The fee every transfer burns, as ZCRYPT text (`"0.01"`). */
export function fee(): Promise<string> {
  return native().fee();
}

/** The summary of saved store bytes, with no keys and no node: a balance while locked or offline. */
export function storeSummary(store: Uint8Array): Promise<StoreSummary> {
  return native().storeSummary(store);
}

/** The version of the native library, which must equal this package's. */
export function nativeVersion(): Promise<string> {
  return native().sdkVersion();
}
