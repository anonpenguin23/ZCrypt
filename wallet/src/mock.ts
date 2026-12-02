/**
 * A browser-only stand-in for the Rust backend, so the screens can be viewed and styled in
 * a plain browser (`npm run dev`, then open http://localhost:1420/?mock=1). Loaded only in
 * dev builds and only with that query flag; production bundles never include it. Every
 * number here is invented.
 */
type Resp = { success: boolean; data?: unknown; error?: string };

// A real zc1 address is 2,008 characters (the ML-KEM key is inside), so the mock uses one of
// that length: QR size and layout in the browser preview then match the real wallet.
const ZC = "zc15feryxhrdz9m6y09mr8wrerwzgj6f8ntxvhxyrdlm5aahn0t09nl4ujy8624fl6zy54klay937yrnujckpak28lrdjg0eel92ue3gm36kcwf9tfwwqltsjqf6h5graeeeex7ervydu284rxqfxhpydcfskh788la77n9fx4s72pdhfpn9sh2kw4wv0ewvlkpp37svkukh9wxw7v4d7q7k98cv7tm49eae922gpfaf7kfgpqxgmvdpsdj05s6grka6gfputqftf78r57xr0v3zxupyu5v3u70svug68eu5y0mydn8fhfsgawxel2w2me46vk59hp4aupc4jy8wx9s3zt3gmsefl593rtmy3p9s9wys8aq463gz082srtvnndjut3kpszqpv70uxmlendw4vgekrgqysm2r9cj0jzat23uqsh450zndktq4c973v0q9s9fezepnnw9fc5lfjfzmgpw9pzghxcurp0lsqay9y7sys0dwalcy7jzvyf4sngq7rl3xdljjaaa8vn97pjayu3cddy9fshg38hwllep2qluenf6kc584q54e8vqjshyecyhm3r3xrjf03m5vhmped9r6ugjlrg2764jnsse0n7e822ydlwu4umgv09t4950hsvp6c6dc34rl3hgd930ceumnpgzm7lqyeau0xwffxa9zqgwzngsm8xynvcswqqna350700p6nrpvl69swmhwlz46hevqjydlvnvwawsjxltwl6rferdpf6rrteu58924vtaznch4u2xq939k68dcknm9r7vhuv5h7p60ezczayrsvy4h34zs53nqypwx7acsmlgltqnf055ah9ve206yz752mxys9dx6lutwg6a08jj33hssvu0t00fjv5yes0wxazxq7wuhzjw8rvvyhtusqxkdzh4fzdszdq56htnydzl7y6xef92e36jn6rnk66phveedqm2m89eha2gqrfe9h2fkj22yxclvngz75rc92wev7tdze2ck8f0vzz58can6n0mchuutpqla0uat7exygkmh9uzzg959rcgpy8vglj2wyks253afs7ds05hzvte235c2s8rhuxsehschfh49uwtrjsn5qzwfjm6hrglwzprqknxkw6ngdh72gq0fuxyf3esqrkul02qzrpet02rxqvf6v6tnynr7qcma9utwxswz84sr3msjd9q2s0v25vc40c77qpmwndey2fzp8x2kfppzgzyzyhvycx0dd8zz9j7xgxdj54mspksjrh57jp6pmxk7rd9j2mqvjrqklxltlks2jdwl289lx5kxee9mphdnsm2cwagzk5fu52auswg4a0v3nff05k205vsx2xvcffnnm3vxx3dcazqemwjapfseq0m6wwt8am5sx60e2sm7ap6t5qclxzsd2vkxad7ph46adte8krs3cerqy66ksxwnewead2gyv7wfk6ajg7kw3csmt7q3k0n57lm9hfncr95gkqqdyjsxfwtukfde29nvld9u88s6wg7lr7afl0l2q25aljahm6ythppz4x7lfzd6g4xh47djm4msrjjkle43kdl84v5ng9zeerenxqzv7rcf9dzatxtz6xqhgnsnt6z5pmrlz86euyqcf76x97dfqmqq89d8g7p30utrhf9jlasrzqrq9cnn2lr5hu72f8h267cu34j3r4qfnm0cccwujq5s3m2zjff3lk9lcvwnreadsqca9kywes57vvdv9tjhkef0zlhxha9f5pk3pxzdlds3mxugsz4vtc9przhalye89s5w9etu2h0wtzskrprs7rxf5qvnux75hsc8h7c2u0fqavz2wyhguxcpyu45w78hf4wrtufuf3660fp3j42slx5a78frd7j8svhms00xcj62rjfpu4guqjthmz6d3tgtwtv99l3tdgvnvqy6rk4jl9q67g30thz2hqkuy8k05crjxlupgp09wt2xnsppxvspa0uxkxtz38al3888";
const STEALTH = "zc1stealthq9x8gf2tvdw0s3jn54khce6mua7lmqqqxw5d8rt4hk0x2pv8mrw5v6e7uy3lgwk2fqe8t4u5d7q9k2m3r5xg7m0pzwjsdq3u4";
const ZBTC = "1234567890123456789";

const receipt = (id: string, kind: string, amount: number, asset: string, dec: number, recipient: string, ts: number) => ({
  id,
  kind,
  amount,
  asset_id: asset,
  decimals: dec,
  recipient,
  timestamp: ts,
  text: `zcrypt-receipt/1\nkind ${kind}\namount ${amount}\nasset ${asset}\nrecipient ${recipient}\nowner_pk 7a1f…\nblind 9c0e…\ncommitment 3b5d…\n`,
});

const fresh = new URLSearchParams(window.location.search).has("fresh");
const slow = new URLSearchParams(window.location.search).has("slow");
const DATA: Record<string, unknown> = {
  wallet_exists: !fresh,
  // phone shell
  mobile_auth_status: { wallet: !fresh, pin: !fresh, biometric: !fresh, biometry_available: true, biometry_type: "faceid", locked_for_s: 0 },
  mobile_unlock: true,
  mobile_confirm: true,
  mobile_create: { address: ZC, seed_phrase: "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual" },
  mobile_adopt: true,
  mobile_set_biometric: true,
  mobile_change_pin: true,
  mobile_forget_copied: true,
  create_bearer: "zcrypt-bearer/1\ncoin zcb1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw5d8rt4hk0x2pv8mrw5v6e7uy3lgwk2fqe8t4u5d7q9k2m3r5xg7m0pzwjsdq3u4l8h\ngas zcb1q8f2tvdw0s3jn54khce6mua7lmqqqxw5d8rt4hk0x2pv8mrw5v6e7uy3lgwk2fqe8t4u5d7q9k2m3r5xg7m0pzwjsdq3u4l8h\n",
  send_onchain: null,
  send_stealth: { file: "zcrypt-note/1\n7a1f9c0e3b5d…" },
  claim_bearer: { amount: 25_000_000, coin_id: "ab12", ticker: "ZCRYPT", decimals: 6 },
  new_stealth_address: null,
  dismiss_pending_secret: null,
  check_receipt: { on_chain: true, names_recipient: true, summary: "On chain: the coin was created for that address." },
  take_opened_files: [],
  prover_selftest: { prove_ms: 2300, verify_ms: 19, proof_bytes: 1_947_000, peak_rss_mb: 640, threads: 6 },
  unlock_wallet: null,
  lock_wallet: null,
  get_address: ZC,
  get_balance: { total: 1_234_567_890, coin_count: 3, scan_height: 227_510 },
  held_assets: [
    { asset_id: "0", ticker: "ZCRYPT", decimals: 6, balance: 1_234_567_890 },
    { asset_id: ZBTC, ticker: "zBTC", decimals: 8, balance: 2_500_000, unbacked: new URLSearchParams(location.search).has("unbacked") ? 1_000_000 : 0 },
    { asset_id: "77", ticker: "zUSDT", decimals: 6, balance: 346_000_000 },
  ],
  registered_assets: [
    { asset_id: "0", ticker: "ZCRYPT", decimals: 6 },
    { asset_id: ZBTC, ticker: "zBTC", decimals: 8 },
    { asset_id: "77", ticker: "zUSDT", decimals: 6 },
  ],
  list_pending_swaps: [],
  swap_asset_settle: [],
  swap_receive_address: ZC,
  swap_asset_start: { ticket: "zcswap1." + "q7x2m9".repeat(40), give_ticker: "ZCRYPT", take_ticker: "zUSDT", my_timeout: 2_640_000, locked: true },
  swap_asset_preview: { receive_ticker: "ZCRYPT", receive_amount: "100000000", receive_decimals: 6, pay_ticker: "zUSDT", pay_amount: "50000000", pay_decimals: 6, their_timeout: 2_640_000, blocks_left: 7200, my_timeout: 2_636_400, pay_balance: "346000000" },
  swap_asset_accept: "Locked. The swap finishes on its own when they collect.",
  whitelisted_assets: ["zBTC", "zETH", "zSOL", "zBNB", "zTON", "zDAI", "zUSDT", "zGOLD"],
  scan_onchain: 0,
  wallet_health: { save_error: null, pending_secrets: 0, pending_deposits: 0, pending_redeems: 0, reward_notice: null },
  note_activity: true,
  app_visibility: false,
  list_pending_secrets: [],
  eth_rpcs_in_use: [["https://ethereum-rpc.publicnode.com", "https://mainnet.gateway.tenderly.co", "https://rpc.mevblocker.io", "https://eth.blockrazor.xyz"], false],
  usdt_pinned_tokens: [["zUSDT", "USDT"]],
  btc_received: { address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", network: "bitcoin", error: "", payments: [{ txid: "5f".repeat(32), vout: 1, sats: 1_380_000, block_height: 978_165, first_seen: Math.floor(Date.now() / 1000) - 1800, spent: false }, { txid: "4e".repeat(32), vout: 0, sats: 150_000, block_height: null, first_seen: Math.floor(Date.now() / 1000), spent: false }] },
  btc_wallet_info: { connected: true, balance: 0.0153, deposit_address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" },
  btc_deposit_address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
  bridge_status: { btc_connected: true, btc_balance: 0.0153, btc_checked: false, zbtc_asset: 1, zbtc_balance: 2_500_000, zbtc_maturing: 500_000, btc_network: "bitcoin", deposit_address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", lp_address: "" },
  bridge_mature: "",
  list_pending_deposits: [{ index: 12, value_sats: 1_000_000, asset_id: "1", btc_locktime: 925_400, funded: true, refund_txid: null, started: 0 }],
  list_pending_redeems: [{ index: 14, value_sats: "750000", escrow_id_hex: "ab".repeat(32), zc_timeout: 2_600_000, funded: false, burn_error: null, claim_error: null, started: 0, payout_to: "bc1q9h7x2c4p0m8kq5t3w6yzn4e7r2u8d0s5a3f6jl" }],
  list_stealth_addresses: [
    { index: 0, address: STEALTH.slice(0, -6) + "k7m2pq", derived: false },
    { index: 1, address: STEALTH, derived: true },
  ],
  mobile_reveal_stealth: "5f1c0a9e3b7d42c6881e0d4fa2b39c7715e6d08a4c3b2f1e9d7a6b5c4d3e2f10",
  get_view_key: "zcview1q8f2tvdw0s3jn54khce6mua7lmqqqxw5d8rt4hk0x2pv8mrw5v6e7uy3lgwk2fqe8t4u5d7q9k2m3r5xg7m0pzwjsdq3u4l8h",
  get_history: [
    { tx_id: "send-41", kind: "send", amount: -250_000_000, counterparty: "zc1qpzry…l8h", timestamp: 41, at: 1761388200, status: "confirmed", asset_id: "0", decimals: 6, receipt_id: "receipt-42" },
    { tx_id: "receive-38", kind: "receive", amount: 500_000_000, counterparty: "bearer claim", timestamp: 38, at: 1761300000, status: "confirmed", asset_id: "0", decimals: 6, receipt_id: "" },
    { tx_id: "bearer-30", kind: "bearer", amount: -1_000_000, counterparty: "bearer coin", timestamp: 30, at: 0, status: "confirmed", asset_id: ZBTC, decimals: 8, receipt_id: "" },
    { tx_id: "shield-12", kind: "shield", amount: 3_500_000, counterparty: "BTC→zBTC", timestamp: 12, status: "confirmed", asset_id: ZBTC, decimals: 8, receipt_id: "" },
    { tx_id: "reward-9", kind: "reward", amount: 14_000_000, counterparty: "epoch 2273", timestamp: 9, status: "confirmed", asset_id: "0", decimals: 6, receipt_id: "" },
  ],
  list_receipts: [receipt("receipt-42", "normal", 250_000_000, "0", 6, ZC, 42), receipt("receipt-31", "bearer", 1_000_000, ZBTC, 8, "", 31)],
  get_settings: {
    node_url: "https://rpc.zcrypt.network",
    btc_url: "http://localhost:18443",
    btc_user: "zcrypt",
    btc_pass: "zcrypt",
    btc_wallet: "demo",
    btc_network: "bitcoin",
    btc_selfcustody: true,
    esplora_url: "https://blockstream.info/api",
    tor_enabled: false,
    tor_proxy: "127.0.0.1:9050",
    broadcast_jitter: true,
    sale_url: "https://buy.zcrypt.network",
    auto_lock_minutes: 10,
    auto_first_claim: true,
  },
  save_settings: null,
  node_status: { connected: true, height: 227_512, app: "zcrypt-registry", version: "2.0.0", error: "" },
  tor_status: { enabled: false, reachable: false, node_routed: false, bridge_routed: false, proxy: "127.0.0.1:9050", detail: "" },
  chain_pin: "zcrypt-1",
  my_assets: [],
  list_validators: [
    { pubkey: "407f6c8d5d1db6206f074f0149930f94bf2d4122cb9ed54f6456056d52a51e38", stake: "20001000000", commission_pct: 10 },
    { pubkey: "90a958575d1db6206f074f0149930f94bf2d4122cb9ed54f6456056d52a51e38", stake: "10000000000", commission_pct: 5 },
    { pubkey: "4b694a5d5d1db6206f074f0149930f94bf2d4122cb9ed54f6456056d52a51e38", stake: "10000000000", commission_pct: 8 },
  ],
  my_unbonding: [],
  my_delegations: [],
  get_claimable: { ready: 0, accruing: 0, accruing_keys: 0 },
  claimable_fees: [],
  claim_rewards: { claimed: 0, coins: 0, warning: "" },
  validator_identity: {
    pubkey_hex: "f957727d5d1db6206f074f0149930f94bf2d4122cb9ed54f6456056d52a51e38",
    bonded: false,
    stake: 0,
    commission_pct: 0,
    ever_bonded: false,
    signed_this_epoch: 0,
    epoch_progress: 0,
    epoch_blocks: 100,
    delegated: "0",
    delegation_count: 0,
  },
  validator_node_key: "VALIDATOR_KEY=eyJub3QtYS1yZWFsLWtleS1wcmV2aWV3LW9ubHk",
  address_kind: "normal",
  estimate_btc_send: { amount_sats: 500_000, fee_sats: 1_118, fee_rate_sat_vb: 7.3, inputs: 2 },
  btc_max_send: { amount_sats: 1_528_882, fee_sats: 1_118, fee_rate_sat_vb: 7.3, inputs: 2 },
};

// The sale desk ("send Bitcoin, get ZCRYPT"): an order advances waiting -> seen -> paid on
// successive polls so the Buy screen's whole life can be viewed.
let usdtBalance = 346_000_000;
let usdcBalance = 59_000_000;
let usdtPolls = 0;
const usdtRedeemList: { index: number; amount: number; receive: number; to: string; status: string; note: string; escrow: string; timeout_height: number; started_at: number; done: boolean; ticker: string; symbol: string; decimals: number; eth_tx?: string; eth_lock_tx?: string }[] = [
  { index: 1, amount: 28_000_000, receive: 23_000_000, to: "0x1111111111111111111111111111111111111111", status: "paid", note: "", escrow: "cd".repeat(32), timeout_height: 1_200_000, started_at: 0, done: true, ticker: "zUSDT", symbol: "USDT", decimals: 6, eth_tx: "ef".repeat(32) },
];
const SALE_QUOTE = { price_sats: 619, min_sats: 20_000, max_sats: 100_000_000, stock_atomic: 184_250_000_000, min_conf: 1, network: "bitcoin", ttl_secs: 86_400, btc_usd: 80_815 };
const saleOrders: Record<string, { sats: number; polls: number; created: number }> = {};
function saleView(id: string) {
  const o = saleOrders[id];
  const status = o.polls < 2 ? "waiting" : o.polls < 4 ? "seen" : "paid";
  return {
    id,
    btc_address: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    sats: o.sats,
    price_sats: SALE_QUOTE.price_sats,
    created: o.created,
    expires: o.created + SALE_QUOTE.ttl_secs,
    status,
    paid_sats: status === "waiting" ? 0 : o.sats,
    confirmations: status === "paid" ? 1 : 0,
    min_conf: SALE_QUOTE.min_conf,
    zcrypt_atomic: status === "paid" ? Math.floor((o.sats * 1_000_000) / SALE_QUOTE.price_sats) : 0,
    zc_txhash: status === "paid" ? "9f1c…e2" : "",
  };
}

// Preview-only staking position. `?rewards=run|del|back|ready` opens that screen; Bond,
// Delegate, Stop, and Unbond move it for the rest of the browser session. None of this
// is chain state.
const REWARDS_PK = "f957727d5d1db6206f074f0149930f94bf2d4122cb9ed54f6456056d52a51e38";
type RewardsMode = "setup" | "run" | "del";
let rewardsMode: RewardsMode = "setup";
let rewardsClaimed = false;
let rewardsUnbonding: { stake: string; release_time: string }[] = [];

function rewardsQuery(): string | null {
  return new URLSearchParams(window.location.search).get("rewards");
}

function seedRewardsPreview() {
  const q = rewardsQuery();
  rewardsMode = q === "run" || q === "del" ? q : "setup";
  rewardsClaimed = false;
  rewardsUnbonding = [];
  const key = `zcrypt.unbonding.${REWARDS_PK}`;
  if (q === "back") {
    rewardsUnbonding = [{ stake: "10000000000", release_time: String(Math.floor(Date.now() / 1000) + 10 * 86400) }];
    localStorage.removeItem(key);
  } else if (q === "ready") {
    localStorage.setItem(key, JSON.stringify([{ stake: "10000000000", release_time: String(Math.floor(Date.now() / 1000) - 3600) }]));
  } else {
    localStorage.removeItem(key);
  }
}

type IndexJob = { running: boolean; phase: string; at: number; total: number; percent: number; coins: number; detail: string };
let indexJob: IndexJob = { running: false, phase: "idle", at: 0, total: 0, percent: 0, coins: 0, detail: "" };

function advanceIndex() {
  if (!indexJob.running) return;
  const tip = 1_389_000;
  if (indexJob.phase === "fetching") {
    indexJob.at = Math.min(tip, indexJob.at + 180_000);
    indexJob.total = tip;
    indexJob.percent = Math.floor((indexJob.at * 90) / tip);
    indexJob.detail = indexJob.at === 0
      ? "Reading the chain from genesis."
      : `Reading the chain, height ${indexJob.at.toLocaleString()} of ${tip.toLocaleString()}.`;
    if (indexJob.at >= tip) {
      indexJob.phase = "indexing";
      indexJob.at = 0;
      indexJob.total = 2_400;
      indexJob.percent = 90;
      indexJob.detail = "Indexing notes, 0 of 2,400 blocks.";
    }
    return;
  }
  if (indexJob.phase === "indexing") {
    indexJob.at = Math.min(2_400, indexJob.at + 600);
    indexJob.percent = 90 + Math.floor((indexJob.at * 9) / 2_400);
    indexJob.coins = 3;
    indexJob.detail = `Indexing notes, ${indexJob.at.toLocaleString()} of 2,400 blocks. 3 coin(s) found so far.`;
    if (indexJob.at >= 2_400) {
      indexJob.running = false;
      indexJob.phase = "done";
      indexJob.percent = 100;
      indexJob.detail = "Index rebuilt: 3 coin(s) indexed.";
    }
  }
}

function mockClaimable() {
  if (rewardsClaimed) return { ready: 0, accruing: 0, accruing_keys: 0 };
  if (rewardsQuery() === "ready") return { ready: 10_000_000_000, accruing: 0, accruing_keys: 0 };
  if (rewardsMode === "run") return { ready: 1_715_032, accruing: 91_127, accruing_keys: 1 };
  if (rewardsMode === "del") return { ready: 240_000, accruing: 91_127, accruing_keys: 1 };
  return { ready: 0, accruing: 0, accruing_keys: 0 };
}

function mockIdentity() {
  const base = DATA.validator_identity as Record<string, unknown>;
  const run = rewardsMode === "run";
  return {
    ...base,
    bonded: run,
    stake: run ? 10_000_000_000 : 0,
    commission_pct: run ? 10 : 0,
    ever_bonded: run,
    signed_this_epoch: run ? 42 : 0,
    epoch_progress: run ? 48 : 0,
    delegated: run ? "4200000000" : "0",
    delegation_count: run ? 3 : 0,
  };
}

function mockDelegations() {
  if (rewardsMode !== "del") return [];
  return [{
    validator_pubkey: "407f6c8d5d1db6206f074f0149930f94bf2d4122cb9ed54f6456056d52a51e38",
    index: 1,
    legacy: false,
    stake: "1000000000",
    commission_pct: 10,
  }];
}

export function installMock() {
  const w = window as unknown as { __TAURI_INTERNALS__?: unknown; __mockSaved?: string[]; __mockOpened?: string[]; __mockBtcSends?: number };
  if (w.__TAURI_INTERNALS__) return;
  seedRewardsPreview();
  // Coins created during this preview. Oldest first, matching the wallet file.
  let pendingSecrets: { id: number; kind: string; label: string; secret: string; created: number }[] = [];
  let nextSecretId = 1;
  w.__mockSaved = [];
  w.__mockOpened = [];
  w.__TAURI_INTERNALS__ = {
    invoke: async (cmd: string, args?: Record<string, unknown>): Promise<unknown> => {
      await new Promise((r) => setTimeout(r, 80));
      // `&slow=1`: a payment takes about as long as on a phone, so its screen can be seen.
      if (slow && ["scan_onchain", "send_onchain", "send_stealth", "create_bearer", "mobile_create", "claim_bearer", "receive_coin"].includes(cmd)) await new Promise((r) => setTimeout(r, 2600));
      if (cmd === "plugin:barcode-scanner|check_permissions" || cmd === "plugin:barcode-scanner|request_permissions") return { camera: "granted" };
      if (cmd === "plugin:barcode-scanner|scan") {
        await new Promise((r) => setTimeout(r, 2500)); // a browser has no camera layer: pretend a code was read
        return { content: ZC, format: "QR_CODE" };
      }
      if (cmd === "plugin:barcode-scanner|cancel") return null;
      if (cmd.startsWith("plugin:")) return 1; // event listen/unlisten ids
      console.log("[mock]", cmd, args ?? "");
      if (cmd === "usdt_info") {
        const none = { available: false, reason: "USDT is not available on this network", tokens: [], ticker: "", symbol: "", decimals: 6, asset_id: "", min_amount: 0, mint_fee: 0, redeem_fee: 0, balance: 0 };
        if (new URLSearchParams(window.location.search).get("usdt") === "off") return { success: true, data: none } satisfies Resp;
        const tokens = [{ ticker: "zUSDT", symbol: "USDT" }, { ticker: "zUSDC", symbol: "USDC" }];
        const usdc = String(args?.token ?? "") === "zUSDC";
        return { success: true, data: { available: true, reason: "", tokens, ticker: usdc ? "zUSDC" : "zUSDT", symbol: usdc ? "USDC" : "USDT", decimals: 6, asset_id: usdc ? "78" : "77", min_amount: 5_000_000, mint_fee: usdc ? 1_000_000 : 2_000_000, redeem_fee: usdc ? 2_000_000 : 3_000_000, balance: usdc ? usdcBalance : usdtBalance, eth_chain_id: 1 } } satisfies Resp;
      }
      if (cmd === "usdt_deposit_address") {
        usdtPolls += 1;
        return { success: true, data: { address: "0x7a3F0c91E2b84d5A6C1e9B0f4D2a8E63c5B17F90", watching: 3, sidecars: 3, deposits: [
          { tx: "aa".repeat(32), log_index: 0, ticker: "zUSDT", symbol: "USDT", value: 250_000_000, block: 21_000_000, status: "minted", note: "" },
          // Walks through the stages as the screen polls: seen on Ethereum, minting, arrived.
          { tx: "bb".repeat(32), log_index: 3, ticker: "zUSDT", symbol: "USDT", value: 100_000_000, block: 21_000_400, status: usdtPolls > 4 ? "minted" : usdtPolls > 2 ? "seen" : "confirming", note: "", eta_secs: Math.max(0, 600 - usdtPolls * 240) },
          { tx: "cc".repeat(32), log_index: 2, ticker: "zUSDT", symbol: "USDT", value: 3_000_000, block: 21_000_500, status: "too_small", note: "", eta_secs: 0 },
          { tx: "dd".repeat(32), log_index: 1, ticker: "zUSDC", symbol: "USDC", value: 60_000_000, block: 21_000_900, status: "minted", note: "" },
        ] } } satisfies Resp;
      }
      if (cmd === "usdt_redeem") {
        const base = Math.round(parseFloat(String(args?.amount ?? "0")) * 1e6);
        const usdc = String(args?.token ?? "") === "zUSDC";
        if (usdc) usdcBalance -= base;
        else usdtBalance -= base;
        const r = { index: usdtRedeemList.length + 1, amount: base, receive: base - (usdc ? 2_000_000 : 3_000_000), to: String(args?.to ?? ""), status: "waiting", note: "", escrow: "cc".repeat(32), timeout_height: 1_286_400, started_at: Math.floor(Date.now() / 1000), done: false, ticker: usdc ? "zUSDC" : "zUSDT", symbol: usdc ? "USDC" : "USDT", decimals: 6 };
        usdtRedeemList.unshift(r);
        return { success: true, data: r } satisfies Resp;
      }
      if (cmd === "usdt_redeems") return { success: true, data: usdtRedeemList } satisfies Resp;
      if (cmd === "usdt_redeem_progress") {
        const next: Record<string, string> = { waiting: "locked", locked: "collecting", collecting: "paid" };
        for (const r of usdtRedeemList) {
          if (next[r.status]) r.status = next[r.status];
          r.done = r.status === "paid";
          if (r.done) r.eth_tx = "9c".repeat(32);
          else if (r.status !== "waiting") r.eth_lock_tx = "7b".repeat(32);
        }
        return { success: true, data: usdtRedeemList } satisfies Resp;
      }
      if (cmd === "buy_quote") return { success: true, data: SALE_QUOTE } satisfies Resp;
      if (cmd === "buy_order") {
        const id = Math.random().toString(16).slice(2).padEnd(32, "0").slice(0, 32);
        saleOrders[id] = { sats: Number(args?.sats ?? 0), polls: 0, created: Math.floor(Date.now() / 1000) };
        return { success: true, data: saleView(id) } satisfies Resp;
      }
      if (cmd === "buy_status") {
        const id = String(args?.id ?? "");
        if (!saleOrders[id]) return { success: false, error: "no such order" } satisfies Resp;
        saleOrders[id].polls += 1;
        return { success: true, data: saleView(id) } satisfies Resp;
      }
      if (cmd === "buy_orders") return { success: true, data: Object.keys(saleOrders).reverse().map((id) => ({ id, sale_url: "mock", created: saleOrders[id].created })) } satisfies Resp;
      if (cmd === "buy_forget") {
        delete saleOrders[String(args?.id ?? "")];
        return { success: true, data: true } satisfies Resp;
      }
      if (cmd === "validator_identity") return { success: true, data: mockIdentity() } satisfies Resp;
      if (cmd === "validator_node_key") {
        // Any password of 8 characters or more opens it in the preview.
        if (String(args?.password ?? "").length < 8) return { success: false, error: "wrong password" } satisfies Resp;
        return { success: true, data: DATA.validator_node_key } satisfies Resp;
      }
      if (cmd === "my_delegations") return { success: true, data: mockDelegations() } satisfies Resp;
      if (cmd === "my_unbonding") return { success: true, data: rewardsUnbonding } satisfies Resp;
      if (cmd === "get_claimable") return { success: true, data: mockClaimable() } satisfies Resp;
      if (cmd === "bond_validator") {
        rewardsMode = "run";
        rewardsClaimed = false;
        return { success: true, data: "Bond broadcast." } satisfies Resp;
      }
      if (cmd === "unbond_validator") {
        rewardsMode = "setup";
        rewardsUnbonding = [{ stake: "10000000000", release_time: String(Math.floor(Date.now() / 1000) + 10 * 86400) }];
        return { success: true, data: "Unbond broadcast. The stake returns after 10 days." } satisfies Resp;
      }
      if (cmd === "delegate_validator") {
        rewardsMode = "del";
        rewardsClaimed = false;
        return { success: true, data: "Delegated." } satisfies Resp;
      }
      if (cmd === "undelegate_validator") {
        rewardsMode = "setup";
        rewardsUnbonding = [{ stake: "1000000000", release_time: String(Math.floor(Date.now() / 1000) + 10 * 86400) }];
        return { success: true, data: "Undelegated. The stake returns after 10 days." } satisfies Resp;
      }
      if (cmd === "claim_rewards") {
        const c = mockClaimable();
        rewardsClaimed = true;
        const now = Date.now() / 1000;
        rewardsUnbonding = rewardsUnbonding.filter((u) => Number(u.release_time) > now);
        return { success: true, data: { claimed: c.ready, coins: c.ready > 0 ? 1 : 0, warning: "" } } satisfies Resp;
      }
      if (cmd === "index_job") {
        advanceIndex();
        return { success: true, data: { ...indexJob } } satisfies Resp;
      }
      if (cmd === "rescan_from_genesis" || cmd === "sync_from_cursor") {
        if (!indexJob.running) {
          indexJob = { running: true, phase: "fetching", at: 0, total: 1_389_000, percent: 0, coins: 0, detail: "Reading the chain from genesis." };
        }
        return { success: true, data: { ...indexJob } } satisfies Resp;
      }
      if (cmd === "wallet_health") {
        // `?rewards=auto` or `?rewards=held`: the automatic first claim's status line.
        const rq = rewardsQuery();
        const reward_notice =
          rq === "auto"
            ? { text: "Claimed 1.250000 ZCRYPT of staking rewards automatically (first claim on a new reward key).", warn: false }
            : rq === "held"
              ? { text: "Claim NOT sent: a coin this claim would create is already on the chain, so claiming now would destroy the 37.000000 ZCRYPT waiting on this reward key instead of paying it out. The balance is still on the ledger. Do not claim it until the wallet says it is safe; report this to the project.", warn: true }
              : null;
        return { success: true, data: { save_error: null, pending_secrets: pendingSecrets.length, pending_deposits: 0, pending_redeems: 0, reward_notice } } satisfies Resp;
      }
      if (cmd === "list_pending_secrets") return { success: true, data: pendingSecrets } satisfies Resp;
      if (cmd === "dismiss_pending_secret") {
        const id = Number(args?.id);
        pendingSecrets = pendingSecrets.filter((s) => s.id !== id);
        return { success: true, data: true } satisfies Resp;
      }
      if (cmd === "address_kind") {
        const a = String(args?.address ?? "");
        const kind = a.toLowerCase().includes("stealth") ? "stealth" : a.startsWith("zc1") ? "normal" : "invalid";
        return { success: true, data: kind } satisfies Resp;
      }
      if (cmd === "save_export") {
        const filename = String(args?.filename ?? "coin.zcrypt");
        w.__mockSaved?.push(filename);
        return { success: true, data: `/Users/chris/Downloads/${filename}` } satisfies Resp;
      }
      if (cmd === "open_external") {
        w.__mockOpened?.push(String(args?.target ?? ""));
        return { success: true, data: true } satisfies Resp;
      }
      // The send spinner needs a moment on screen. These answers are still invented.
      if (cmd === "create_bearer" || cmd === "send_stealth" || cmd === "send_onchain" || cmd === "withdraw_btc") {
        await new Promise((r) => setTimeout(r, 700));
      }
      if (cmd === "create_bearer") {
        const secret = String(DATA.create_bearer);
        const amount = Number(args?.amount ?? 0);
        pendingSecrets = [...pendingSecrets, { id: nextSecretId++, kind: "bearer", label: `bearer coin: ${amount} base units of asset 0`, secret, created: Math.floor(Date.now() / 1000) }];
        return { success: true, data: secret } satisfies Resp;
      }
      if (cmd === "send_stealth") {
        const file = String((DATA.send_stealth as { file: string }).file);
        const amount = Number(args?.amount ?? 0);
        pendingSecrets = [...pendingSecrets, { id: nextSecretId++, kind: "stealth_note", label: `stealth note for zc1… (${amount} base units of asset 0)`, secret: file, created: Math.floor(Date.now() / 1000) }];
        return { success: true, data: { file } } satisfies Resp;
      }
      if (cmd === "send_onchain") {
        if (String(args?.recipient ?? "").includes("fail")) return { success: false, error: "proof failed" } satisfies Resp;
        return { success: true, data: null } satisfies Resp;
      }
      if (cmd === "withdraw_btc") {
        w.__mockBtcSends = (w.__mockBtcSends ?? 0) + 1;
        return { success: true, data: "mocktxid0123456789abcdef" } satisfies Resp;
      }
      // `?buy=hang` leaves the fee quote pending. `?buy=late` resolves it after the
      // screen has had time to leave the check, so a late quote must not send.
      if (cmd === "estimate_btc_send") {
        const mode = new URLSearchParams(window.location.search).get("buy");
        if (mode === "hang") await new Promise((r) => setTimeout(r, 120_000));
        if (mode === "late") await new Promise((r) => setTimeout(r, 1500));
      }
      if (cmd in DATA) return { success: true, data: DATA[cmd] } satisfies Resp;
      return { success: false, error: `mock: no canned answer for ${cmd}` } satisfies Resp;
    },
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main" } },
    convertFileSrc: (p: string) => p,
    transformCallback: (cb: (v: unknown) => void) => cb,
  };
}
