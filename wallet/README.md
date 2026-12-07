# ZCrypt Wallet

A post-quantum desktop wallet (Tauri + React), styled after the plonky2 wallet's
cypherpunk-terminal look and wired to **this** project's `zcrypt-core` subsystems:

- **BIP-39** create / restore (24-word recovery phrase; one phrase covers normal
  **and** HD-derived stealth addresses)
- **bech32m** `zc1…` addresses (normal + stealth) and `zcb1…` bearer coins
- **ML-KEM** encrypted note send / receive, Poseidon2 commitments
- Local ledger for balance + history; password-encrypted keystore at rest

## Run (dev)

```bash
cd wallet
npm install
npm run tauri:dev      # launches the desktop app (compiles the Rust backend first)
```

The first `tauri:dev` compiles `zcrypt-core` + `zcrypt-shield` (nightly + the
vendored `p3-util` patch, inherited via `rust-toolchain.toml` and the backend
`[patch.crates-io]`), so it takes a few minutes. Subsequent runs are fast.

Frontend-only preview (no backend commands): `npm run dev`.

## Screens

`Balance` · `Receive` · `Send` · `History` · `Mint` · `Settings` — tab navigation,
matching the reference wallet's theme (`#0a0e1a` bg, neon-cyan `#00ffff` accent,
monospace, glow effects).

## Wiring (Tauri commands → zcrypt-core)

| Command | zcrypt-core |
|---|---|
| `create_wallet` / `restore_wallet` | `keys::new_account` / `Account::from_mnemonic` (BIP-39) |
| `get_address` / `get_stealth_address` | `Account::normal_address / stealth(i)` → `to_bech32` |
| `send_coin` | `keys::send` (ML-KEM note + commitment) |
| `receive_coin` | `Account::receive` |
| `create_bearer` / `claim_bearer` | `BearerCoin` |
| `mint_coins` | demo issuance |
| `get_seed_phrase` | password-gated keystore decrypt |

## On-chain transacting (wired ✅)

Point the wallet at your node in **Settings → Consensus Node** (default
`http://localhost:36657`). Then:

- **Portfolio** (front page) → one tile per asset held: ZCRYPT, each shielded asset, and
  Bitcoin L1 (checked on click only, since that asks the Esplora server about your address).
- **Receive** → your normal address and Bitcoin deposit address, the drop zone for bearer
  coins / stealth notes / receipts, stealth addresses with their backup keys, and the view key.
- **Devnet faucet** → the `0x56` faucet (`fund_onchain`) is still a backend command the live
  test uses, but it has no button; real ZCRYPT comes from block rewards and bearer coins.
  One coin is enough to spend: a ZCRYPT send burns its gas inside its own proof.
- **Send** → builds a real hidden-amount shield tx (up to 2 inputs, each hidden in
  the whole pool, 3 outputs + encrypted notes), broadcast via `broadcast_tx_commit`.
  ZCRYPT goes as a single-proof `0x6A` (output[0] is the revealed 0.01 burn); any
  other asset goes as a `0x55` bundle with a separate ZCRYPT gas note.
- **Refresh** → scans new blocks, trial-decrypts on-chain notes to find incoming
  coins, and marks spent coins by checking the nullifier registry.
  On the phone a restore shows the first sync full screen and resumes it if the
  connection drops; Home says when a scan stopped short, and every payment first brings
  the wallet up to date so a coin spent from another device is not offered again.

Verified end-to-end against the live chain: fund → hidden send → scan/receive →
double-spend rejection (see `scratchpad/onchain-e2e`). Requires the node to be
built from current source (it adds the `/commit/leaves` query + on-chain
`enc_notes`); rebuild with `cd chain && docker compose up -d --build`.

## Scope / TODO

Decoy selection is uniform-random with replacement on a small devnet pool
(privacy improves as the tree grows; age-weighting is a follow-up). The keystore
KDF is a demo SHA3-stretch — production should use Argon2id. The reference
wallet's cross-chain swap screens are not ported.

## Privacy model of the wallet (what leaves this machine)

- Tor is off by default, so a fresh install reaches `https://rpc.zcrypt.network` directly.
  With Tor turned on in Settings, node RPC goes through Tor and fails closed, and queries,
  broadcasts and bridge traffic each use a separate Tor circuit (distinct SOCKS credentials
  per class).
- A remote node must be `https://` or a `.onion`; plain `http://` is accepted only for a
  node on this machine.
- The wallet downloads blocks and leaves and trial-decrypts locally. It never asks the
  node whether a specific nullifier is spent: spent status is derived from the nullifiers
  in the blocks it already fetched.
- Every claim, bond, delegation, mint, bridge deposit and redeem uses a fresh stealth
  sub-key (an HD index that is logged and recovered from the chain on restore). The reusable
  payment address is never published by those actions. Bridge deposits and redeems also use a
  fresh Bitcoin refund / payout key per operation.
- Reward balances are looked up when you open Rewards (that sends the reward keys, not the
  payment address, to the node). With "claim first rewards automatically" on (Settings,
  default on), each sync also asks about reward keys that have never been claimed, at most
  once every five minutes, and claims one as soon as it reaches 1 ZCRYPT. A wallet that
  has never bonded or delegated asks nothing.
- Bonding never handles the validator's consensus private key: the host signs, the wallet
  submits the signature.
- A random 0.25 to 2.5 s delay precedes every broadcast (Settings toggle).

### Known protocol-level limits (not fixable in the wallet)

- `reward_address = H(pk)`: a bond or delegation publishes the hash of its reward key, and the
  first CLAIM on that key publishes the key itself, so every claim on ONE reward key links to
  that bond. The wallet uses a fresh stealth key per bond and per delegation, which confines
  the linkage to one action; only a shielded claim path in the protocol would remove it.
- Legacy bindings: a bond made with the CLI tool (`bond_validator`) or a delegation made before
  per-action keys used the main account's reward address. The scanner still recognises them
  (marked `legacy`) so those rewards are visible and claimable, but they are linkable to the
  payment address.

### What contacts Bitcoin services, and when

- The Bitcoin balance on the Balance tab and the Bridge tab's Bitcoin figure are fetched ONLY
  when you click "Check Bitcoin"; automatic refreshes never contact the Esplora server, because
  an address-indexed lookup tells that server which address is yours. Every Bitcoin-side
  session gets a Tor circuit of its own, and every broadcast gets a fresh circuit too.
- A remote Esplora endpoint must be https or a .onion (same rule as the node URL).
- An interrupted BTC to zBTC deposit is recorded (index, preimage, Bitcoin tip) before any BTC
  moves; "Diagnose and fix" on the Bridge tab finds the funding UTXO and finishes the shield.

## Session

The desktop wallet locks itself after 10 minutes without input (Settings, Session; 0 turns
it off) and when the computer wakes from a longer sleep. The phone locks after 2 minutes in
the background. The backend keeps the clock and does the locking; a send in progress
finishes first, and pending swaps, deposits and redeems keep settling while locked.

The validator's node setup line (`VALIDATOR_KEY=...`, the consensus signing key) is not
loaded with the Rewards screen. It is shown or copied only after the wallet password, and
hidden again after a minute.

A release build that carries reserve key pins (`ZCRYPT_RESERVE_PK_PINS`) works only with
the chains in that list: a node that reports another chain id is refused. A build without
pins (development, the live tests) remembers the first zBTC reserve key it sees per chain
in `reserve_keys.json`.

## Files on disk

`~/.zcrypt` is created 0700; `keystore.json` (Argon2id + ChaCha20-Poly1305 sealed phrase),
`coins.enc`, `settings.json` and `chain_id.txt` are written 0600. `settings.json` holds the
bitcoind RPC password only in regtest / bitcoind mode; self-custody mode (default) needs none.

## iOS app

Measured on an iPhone 16 Pro Max (iOS 26.6.2), release build, 2-input / 3-output spend: prove 2.4 s, verify 20 ms, proof 2.1 MB, peak memory 87 MB on 6 cores. The same proof takes 1.4 s on an M-series Mac.

The phone runs the same Rust backend behind its own shell (`src/mobile/`): a portfolio
home, Send, Receive and History on a bottom tab bar, nothing else. Preview it in a browser
with `npm run dev` and `http://localhost:1420/?mock=1&mobile=1` (`&fresh=1` for onboarding).

**Session.** Onboarding asks for a 6-digit PIN and then offers Face ID / Touch ID. The
keystore is unchanged (mnemonic sealed with Argon2id + ChaCha20-Poly1305); on a phone the
password is a random device secret that is kept sealed under the PIN in `pin.json` and, when
biometrics are on, in the iOS Keychain. The Face ID sheet is raised from Rust
(`tauri-plugin-biometric`), so the webview never sees the secret. Five wrong PINs start a
30 s lockout that doubles with every further miss, up to 24 hours; setting the phone's
clock back does not shorten it. Opening the app, and every payment, needs Face ID or the
PIN: the backend refuses a payment command that does not follow a check made in the last
minute, and each check covers one payment.
On iOS two Keychain items back this up. `pin.json` is encrypted a second time under a
random key that stays on the device, so a copy of the file (a backup, a file dump) cannot
be used to try all one million PINs. The Face ID copy of the secret is bound to the
enrolled biometrics: the system asks for Face ID when the item is read and refuses
otherwise, and enrolling a new face or finger voids it until the PIN switches it on again.
A backup restored onto another phone therefore opens with the recovery phrase, not the
PIN. Android does not have the second layer on `pin.json` yet; there the app's files are
kept out of Google backup and phone-to-phone transfer, and the window is closed to
screenshots and the recents thumbnail.
A wallet created with a password by an earlier build is adopted on first launch: the
password is asked once and replaced by the PIN. Commands: `mobile_auth_status`,
`mobile_create`, `mobile_adopt`, `mobile_unlock`, `mobile_confirm`, `mobile_set_biometric`,
`mobile_change_pin` (`src-tauri/src/mobile_auth.rs`).

**Build and install** (Xcode 26, a paired device, toolchain targets
`aarch64-apple-ios` / `aarch64-apple-ios-sim`):

```sh
npx tauri ios build --export-method debugging
xcrun devicectl device install app --device <id> "src-tauri/gen/apple/build/arm64/ZCrypt Wallet.ipa"
```

`npx tauri ios build --target aarch64-sim --debug` makes a simulator app (no Face ID,
no file hand-off there). Data lives in the app's sandbox; exports go to Documents (visible
in Files). A `.zcrypt` file opened with the app (AirDrop, Files, Mail) is credited under
Receive. The prover self-test is behind the `selftest-on-launch` feature and writes
`Documents/selftest.json`.

Android: the Tauri Android project is in `src-tauri/gen/android`.

Not yet: a `zcrypt:` URL scheme, push notifications.

## Signing and notarization (macOS)

`bundle.macOS.signingIdentity` in `src-tauri/tauri.conf.json` is `null` so a build works
without an Apple certificate (the app is ad-hoc signed and Gatekeeper warns on other Macs).
For distribution set the environment at build time instead of editing the config:

```bash
APPLE_SIGNING_IDENTITY="Developer ID Application: <team>" \
APPLE_ID=<apple id> APPLE_PASSWORD=<app-specific password> APPLE_TEAM_ID=<team id> \
npm run tauri:build
```

Tauri signs the `.app` and notarizes that bundle when the `APPLE_*` variables are
present. It then wraps the app in a Developer ID signed disk image and does not
notarize the image. Gatekeeper checks the file a browser saved. A notarized app
inside an image with no ticket of its own is rejected, and the app never opens.

The release workflow submits that image to the notary service, staples the ticket,
and replaces the draft asset before `SHA256SUMS` is written. A tag `vX.Y.Z` that
matches the version in `package.json`, `src-tauri/Cargo.toml`, and `tauri.conf.json`
runs `.github/workflows/wallet-release.yml`. That builds a signed, notarized macOS
DMG, a Windows MSI, and a Linux `.deb` and AppImage, uploads them to a draft
prerelease, and adds `SHA256SUMS`. The MSI is Authenticode-signed through Azure
Artifact Signing when the `AZURE_*` and `ARTIFACT_SIGNING_*` secrets are set (the
workflow header lists them); an unsigned MSI trips Defender's reputation check, so
set them before a public release. Publish the draft after checking the assets.
There is no auto-update channel.

### Checking a download

Each installer carries three separate assurances:

- **Who published it.** The macOS DMG is Developer ID signed and notarized, and the Windows MSI is Authenticode-signed. The operating system checks this when the file is opened.
- **That the file is intact.** `SHA256SUMS` on the release lists the hash of every installer: `shasum -a 256 -c SHA256SUMS`.
- **Where it was built, and from which commit.** For releases after 0.2.7, the release workflow records a build provenance attestation for every hash in `SHA256SUMS`. It is signed through Sigstore with the workflow's own identity and written to a public transparency log. With the GitHub CLI:

  ```bash
  gh attestation verify ZCrypt.Wallet_X.Y.Z_aarch64.dmg --repo echelonlabsresearch/ZCrypt
  ```

  The output names the workflow file, the tag, and the commit the file was built from.

The attestation proves the installer came out of GitHub's runner for that commit. It is not a reproducible build: compiling the same commit on another machine does not give a byte-identical file, because the macOS and Windows signatures and the notarization ticket are part of it.

A release that already went out with an unstapled image can be repaired without a
rebuild. Stapling changes the file, so the repair rewrites the DMG lines in
`SHA256SUMS`:

```bash
gh workflow run wallet-release.yml -f repair_tag=v0.1.0
```

A DMG built on a machine, rather than by that workflow, needs the same staple
before anyone else opens it. This leaves the file in place and does not upload it:

```bash
APPLE_ID=<apple id> APPLE_PASSWORD=<app-specific password> APPLE_TEAM_ID=<team id> \
  bash .github/workflows/staple-dmg.sh --built '*.dmg'
```

## Tracked dependency advisories

See the comment block in `src-tauri/Cargo.toml`: `glib`/`gtk3` 0.18 (Linux, unmaintained
bindings pulled by Tauri), `proc-macro-error` and `paste` (build-time only). Re-run
`cargo audit` in `src-tauri` on every dependency bump.
