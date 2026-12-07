# react-native-zcrypt

Private ZCRYPT payments in a React Native app. The package wraps the ZCrypt wallet core
([`impl/wallet-core`](../../impl/wallet-core)) compiled for iOS and Android and gives it a
typed TypeScript API. That covers opening an account from a recovery phrase, syncing from a
node, balance and history, and planning, proving and broadcasting a private transfer.

The Rust core does no I/O. This package does the HTTP to the node in JavaScript, with an
injectable `fetch`, timeouts and `Retry-After` handling, and hands the coin store to your
storage as bytes. The keys stay inside the native library on the device.

Version 0.1.0. Same scope as the wallet core: ZCRYPT transfers between `zc1…` addresses, one
account per phrase.

## Not audited

ZCrypt's circuit and note encryption have had no external audit
([running.md](../../running.md), "Security & privacy"). A soundness bug there can create coins
that nobody can see, and nothing in this package can detect that. Tell your users where money
moves.

## Requirements

- React Native with the Expo Modules API: an Expo app (SDK 52 or later), or a bare React Native
  app after `npx install-expo-modules`.
- iOS 16 or later on arm64 (devices and the Apple-silicon simulator). The app's deployment target
  must be 16.0 or higher (Expo's default is 15.1: set `ios.deploymentTarget` with
  `expo-build-properties`, as the example does, or CocoaPods leaves the module out). Build the
  simulator for arm64 only (`ARCHS=arm64`): the library has no x86_64 simulator slice.
- Android `arm64-v8a` phones and the `x86_64` emulator. 32-bit Android is not supported:
  `zcrypt-shield` does not compile for 32-bit targets. There, `isSupported()` returns `false`.

## Install

```sh
npm install react-native-zcrypt
npx expo prebuild        # or `npx pod-install` in a bare app
```

The npm package ships the compiled library (`ios/ZcryptReactNative.xcframework` and
`android/generated/jniLibs`) and its generated Swift and Kotlin bindings. An app that installs
it needs no Rust toolchain.

## Usage

```ts
import { describeAddress, isSupported, isZcryptError, openWallet, type StoreStorage } from "react-native-zcrypt";

const storage: StoreStorage = {
  // One store per account (its receive address) and chain generation: a store of another
  // account is refused with `account-mismatch`.
  load: (chainTag, account) => myEncryptedStore.get(`zcrypt:${account}:${chainTag}`), // Uint8Array | null
  save: (chainTag, account, bytes) => myEncryptedStore.set(`zcrypt:${account}:${chainTag}`, bytes),
};

if (isSupported()) {
  const wallet = await openWallet(
    { mnemonic: phrase },                         // or { seed: bip39Seed64 }
    { node: { url: "https://rpc.zcrypt.network" }, storage, birthHeight: "tip" },
  );
  const address = await wallet.address();         // zc1…, 2,008 characters

  const { summary } = await wallet.sync({ onProgress: ({ scannedTo, target }) => show(scannedTo, target) });
  console.log(summary.spendable, summary.history);

  const recipient = await describeAddress(pasted); // show recipient.fingerprint
  const plan = await wallet.planTransfer(recipient.address, "1.25");
  // Show plan.amount, plan.fee, plan.change and plan.to.fingerprint. On approval:
  try {
    const { hash, height } = await wallet.send({ onPhase: (phase) => show(phase) });
  } catch (err) {
    if (isZcryptError(err, "node-refused")) { /* refused, or no answer in time: it may still be included, so sync before sending again */ }
    else throw err;
  }

  await wallet.close();                            // wipes the keys
}
```

`birthHeight` is where a store that was never saved starts scanning. A restored phrase leaves it
unset and scans from block 1, which finds every coin. A wallet created now needs no blocks
before its creation, so it can start at the tip: `"tip"` is the node's tip at the **first
successful sync**, less `birthMargin` (10) blocks, not the tip when the wallet was created. The
address can be paid as soon as it is shown, and that first sync may come later (offline, the node
down, the app closed), so an app that shows the address first records
`(await wallet.nodeInfo()).latestHeight - birthMargin` at creation and passes that number.

A payment before a store's first block is not lost, only not read yet. `summary.birthday` is the
store's first block and `summary.earlierUnscanned` says that blocks before it may hold coins (a
store that started above block 1: a restored phrase, or a wallet whose first sync came late;
the SDK flags every new store whose first block is above 1, and an app that knows the phrase is new
calls `confirmNothingEarlier()`). To read them:

```ts
const offers = await wallet.restartOffers();      // [{ birthday: "days:7", height }, …, { birthday: "genesis", height: 1 }]
await wallet.restart(offers[0].birthday);         // scans again from there, then syncs
await wallet.confirmNothingEarlier();             // or: the person says nothing was received before
```

A restart keeps the transfers the store sent and its change keys. It refuses (`restart-later`)
a start after the first block that held something the store knew, and offers none of those.

The example app in [`example/`](example) runs this flow on a phone.

### Storing the coin store

There is one store per chain generation (`chainTag`, which is `chainId:genesisHash`). The SDK
saves it in three places: after every sync window, so an interrupted sync resumes; after the
proof, because the proof used a change key; and after the node's answer. The bytes hold no spend
secret, but they do hold coin values and blinds, so encrypt them at rest. A common pattern is a
random key in `expo-secure-store` (Keychain or Keystore) and the bytes encrypted with it in a
file. `storeSummary(bytes)` reads a saved store with no keys and no node. Use it to show a
balance while the wallet is locked.

### The node

`node` takes the client options, or a `NodeClient` you build yourself:

| Option | Default | |
|---|---|---|
| `url` | (required) | The node's CometBFT RPC, for example `https://rpc.zcrypt.network`. |
| `fetch` | global `fetch` | Route through your own stack: a proxy, Tor, certificate pinning. |
| `allowInsecureHttp` | `false` | Plain `http://` is accepted only for `localhost`, `127.0.0.1` and `::1` unless set. Use it for a devnet on your LAN, never for a public node. |
| `readTimeoutMs` | 240,000 | One read, body included. A `tx_search` page holds up to ten transfers of 2 to 4 MB each. |
| `broadcastTimeoutMs` | 180,000 | The broadcast uploads about 2.8 MB, and the node answers after a block includes it. |
| `maxRetries` | 5 | Retries of one request after a 429 (and, for reads, a 503). |
| `maxRetryWaitMs` | 60,000 | The longest wait the client accepts. If the node asks for more, the request fails with `rate-limited` and `retryAfterMs`. |
| `baseBackoffMs` | 1,000 | The first wait when the node gives no `Retry-After`. It doubles on each retry. |

ZCrypt's public edge allows 600 reads a minute and answers 429 with `Retry-After` beyond that.
The client waits as long as the node asks. It retries nothing else, so your app sees every
real failure. A broadcast is retried only on 429, which the edge sends before the node sees
the request. Any other failure may have reached the node, so the SDK never sends a transfer
twice. The next sync shows whether it landed.

`syncWindowBlocks` (default 10,000) sets how many blocks one scan and one save cover. A scan reads
one transaction per request: a transfer with its proof is up to 5.8 MB of JSON, and the phone's HTTP
stack holds a whole reply in memory (ten at once ran an Android app out of its heap), so a page is
bounded in bytes. A restore reads about one request per transaction in the blocks it scans.

### Errors

Every rejection is a `ZcryptError` with a stable `kind`, and the message is for people:

| Kind | Meaning |
|---|---|
| `mnemonic`, `seed` | Not a valid recovery phrase or 64-byte seed. |
| `address`, `amount` | A malformed recipient or amount (more than 6 decimals, zero, too large). |
| `insufficient-funds`, `needs-consolidation` | The balance does not cover amount + 0.01 fee, or it is spread over more than two coins. |
| `coin-not-on-chain` | A selected coin is not in the node's tree. Sync and plan again. |
| `restart-later` | A scan again from that block would skip one that held something the store knew. Start at that block or earlier. |
| `chain-mismatch` | The saved store belongs to another chain than the node serves. |
| `account-mismatch` | The saved store belongs to another recovery phrase than the open wallet's. Open it with the phrase it was made for. |
| `node`, `node-refused` | A malformed node reply, or the node refused the request or the transfer. |
| `prove`, `bind-check` | The proof failed, or the proved transfer failed its own check and was not released. |
| `url`, `network`, `timeout`, `aborted`, `http`, `rate-limited` | Transport. `http` and `rate-limited` carry `status`, and `rate-limited` also carries `retryAfterMs`. |
| `closed`, `no-store`, `no-plan`, `no-proved`, `input`, `store` | Order of calls: the wallet was closed, never synced, nothing reviewed, or bad input. |
| `unsupported` | The native module is not linked, or the device is 32-bit. |

Every call accepts an `AbortSignal` (`signal`) where it does I/O.

## API

| Function | |
|---|---|
| `isSupported()` | Whether the native module is linked and built for this device. |
| `openWallet(source, options)` | `source`: `{ mnemonic, passphrase? }` or `{ seed }`. Returns a `ZcryptWallet`. |
| `wallet.address()` | The reusable receive address. |
| `wallet.nodeInfo()` | `{ chainId, genesisHash, latestHeight, chainTag, indexLag }`. |
| `wallet.sync({ onProgress, signal })` | Scans up to the tip less 2 blocks. Returns `{ node, summary, received }`. |
| `wallet.summary()` | `{ chainTag, scanHeight, birthday, earlierUnscanned, spendable, spendableAtomic, coins, history }`. |
| `wallet.restartOffers()`, `wallet.restart(birthday)`, `wallet.confirmNothingEarlier()` | Scan blocks before the store's first one: the starts on offer, a scan again from one of them (then a sync), and the answer that nothing was received earlier. |
| `wallet.planTransfer(to, amount, { signal })` | Syncs, then returns the plan to approve: `{ to, amount, fee, change, inputs }`. |
| `wallet.send({ onPhase, signal })` | Proves and broadcasts the approved plan. Returns `{ hash, height }`. Phases: `tree`, `proving`, `broadcasting`. |
| `wallet.discardPlan()`, `wallet.exportStore()`, `wallet.close()` | |
| `describeAddress(text)` | `{ address, kind, short, fingerprint }`. |
| `parseAmount(text)`, `formatAmount(atomic)`, `fee()` | ZCRYPT text and atomic units (6 decimals). The fee is 0.01. |
| `storeSummary(bytes)` | The summary of saved store bytes, with no keys. |
| `NodeClient`, `normalizeNodeUrl`, `parseRetryAfter` | The HTTP client, for apps that build their own. |

Calls on one wallet run one after another. The proof takes seconds of CPU and about 35 MB, and
it runs off the JavaScript thread.

## How it is built

```
sdk/react-native/
  rust/            zcrypt-react-native: a uniffi Session over zcrypt-wallet-core (no I/O)
  ios/             Expo module in Swift + podspec; the xcframework and bindings are built
  android/         Expo module in Kotlin + Gradle; the .so files and bindings are built
  src/             TypeScript: the typed bridge, the node client, ZcryptWallet
  scripts/         build-rust.mjs: cargo (cargo-ndk for Android), then uniffi-bindgen
  example/         an Expo app that runs the whole flow
```

The Rust crate is a workspace of its own, on stable Rust, with a lockfile seeded from
`impl/Cargo.lock`. The node's workspace and lockfile do not change. Values cross the bridge as
strings: node replies as the text the node sent, results as JSON, and amounts as decimal
strings. JavaScript does no amount arithmetic, and the Swift and Kotlin glue is one line per
function.

## Develop

```sh
cd sdk/react-native
npm ci
npm test                    # TypeScript: the node client and the wallet against a mocked node
npm run typecheck
cd rust && cargo test --locked && cargo clippy --all-targets --locked -- -D warnings

# Native outputs (needed by the example app and by `npm pack`):
ANDROID_NDK_HOME=/path/to/ndk npm run build:android   # needs cargo-ndk
npm run build:ios                                      # on macOS with Xcode
```

The Rust tests prove a real transfer through the session. They scan a funding transfer, plan
and prove a payment, record the node's answer, and check that the recipient finds the payment.

Run the example on a device or emulator:

```sh
npm run build:android            # once, and after a Rust change
cd example && npm install && npx expo run:android   # or run:ios after npm run build:ios
```
