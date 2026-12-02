import { ReactNode, useCallback, useEffect, useState } from "react";
import BtcToZbtc from "./BtcToZbtc";
import { call, etherscanTx, fmtAsset, openExternal, usdtDepositAddress, usdtDepositStage, usdtInfo, usdtRedeems, type UsdtDepositSeen, type UsdtRedeem } from "../lib/api";

interface PendingDeposit {
  index: number;
  value_sats: number;
  btc_locktime: number;
  funded: boolean;
  refund_txid: string | null;
  /** Unix seconds, or 0 on an older record. */
  started_at?: number;
  funding_txid?: string | null;
  /** Confirmations the lock has and needs, when the wallet is counting them. */
  confs?: [number, number] | null;
  /** The lock's deadline has passed, so the BTC can be taken back. */
  refundable?: boolean;
}
interface PendingRedeem {
  index: number;
  value_sats: string;
  escrow_id_hex: string | null;
  zc_timeout: number;
  funded: boolean;
  burn_error: string | null;
  claim_error: string | null;
  payout_to?: string | null;
  funding_txid?: string | null;
  /** Confirmations the bridge's Bitcoin has and needs, when the wallet has read them. */
  confs?: [number, number] | null;
  /** The wallet's own Bitcoin transaction paying the BTC out, once sent. */
  payout_txid?: string | null;
}
interface BridgeStatus {
  zbtc_maturing: number;
}
interface BtcReceived {
  address: string;
  network: string;
  /** What this wallet has seen arrive, kept in the wallet itself. */
  payments: { txid: string; vout: number; sats: number; block_height: number | null; first_seen: number; spent: boolean }[];
  /** Why the last look at the Bitcoin server failed, or "". */
  error: string;
}

/** The page of one Bitcoin transaction, on mainnet only. */
const bitcoinTx = (txid: string, network: string) => (network === "bitcoin" && /^[0-9a-f]{64}$/.test(txid) ? `https://mempool.space/tx/${txid}` : "");

type Tone = "wait" | "ok" | "bad";
interface Row {
  key: string;
  /** When it happened (unix seconds). Left out for a transfer under way with no known time: those sort as now. */
  when?: number;
  title: string;
  amount: string;
  /** How many stages this kind of transfer has, and the one it is at (1-based). */
  steps: number;
  step: number;
  tone: Tone;
  detail: string;
  note?: string;
  actions?: ReactNode;
  /** The Ethereum transaction behind it (hex), when there is one to show. */
  ethTx?: string;
  /** What that transaction is, in a few words. */
  ethTxLabel?: string;
  /** The Bitcoin transaction behind it and the network it is on. */
  btcTx?: string;
  btcNetwork?: string;
}

const short = (a: string) => (a.length > 16 ? `${a.slice(0, 8)}…${a.slice(-6)}` : a);
const btcAmt = (sats: number) => fmtAsset(sats, 8);

function depositRow(x: UsdtDepositSeen, finalized?: number | null): Row {
  const st = usdtDepositStage(x, x.ticker);
  // Ethereum makes a block every 12 seconds and finality trails the newest block by about 80.
  const age = finalized ? Math.max(0, finalized + 80 - x.block) * 12 : undefined;
  return {
    key: `ud:${x.tx}:${x.log_index}`,
    when: age === undefined ? (st.step === 3 ? 0 : undefined) : Date.now() / 1000 - age,
    ethTx: x.tx,
    ethTxLabel: "Ethereum deposit",
    title: `${x.symbol} deposit`,
    amount: `+${fmtAsset(x.value, 6)} ${x.ticker}`,
    steps: 3,
    step: st.step === 0 ? 1 : st.step,
    tone: st.step === 3 ? "ok" : st.step === 0 ? "bad" : "wait",
    detail: st.step === 3 ? `Arrived in this wallet as ${x.ticker}` : st.step === 0 ? st.detail : `${st.title}. ${st.detail}`,
  };
}

function redeemRow(r: UsdtRedeem): Row {
  const sym = r.symbol || "USDT";
  const coin = r.ticker || "zUSDT";
  const d = r.decimals || 6;
  const base = { key: `ur:${r.index}`, when: r.started_at || undefined, title: `${sym} to ${short(r.to)}`, amount: `−${fmtAsset(r.amount, d)} ${coin}`, steps: 5, note: r.note && !r.done ? r.note : undefined, ethTx: r.eth_tx || r.eth_lock_tx || undefined, ethTxLabel: r.eth_tx ? "Ethereum payout" : "Set aside on Ethereum" };
  switch (r.status) {
    case "burning":
      return { ...base, step: 1, tone: "wait", detail: `Locking your ${coin}` };
    case "waiting":
      return { ...base, step: 2, tone: "wait", detail: `Waiting for the bridge to set the ${sym} aside` };
    case "locked":
      return { ...base, step: 3, tone: "wait", detail: `${sym} set aside. Waiting for Ethereum to make it final, about 15 minutes` };
    case "collecting":
      return { ...base, step: 4, tone: "wait", detail: "Paying out" };
    case "paid":
      return { ...base, step: 5, tone: "ok", detail: `Paid: ${fmtAsset(r.receive, d)} ${sym} sent` };
    case "released":
      return { ...base, step: 2, tone: "bad", detail: `Not paid. Your ${coin} comes back at block ${r.timeout_height.toLocaleString()}` };
    case "refunded":
      return { ...base, step: 2, tone: "bad", detail: `Not paid. Your ${coin} is back in this wallet` };
    default:
      return { ...base, step: 1, tone: "wait", detail: r.status };
  }
}

/** An Ethereum transaction id. A click opens its page on Etherscan in the browser. */
function EthTx({ tx, label, chain }: { tx: string; label: string; chain?: number }) {
  const hex = `0x${tx.replace(/^0x/i, "")}`;
  const url = etherscanTx(tx, chain);
  const shown = `${hex.slice(0, 14)}…${hex.slice(-10)}`;
  return (
    <div className="flow-tx">
      <span>{label}</span>
      {url ? (
        <>
          <code title={hex}>{shown}</code>
          <button className="flow-open" type="button" title="Opens Etherscan in your browser" onClick={() => void openExternal(url).catch(() => {})}>
            View on Etherscan ↗
          </button>
        </>
      ) : (
        <code title={hex}>{shown}</code>
      )}
    </div>
  );
}

/** A Bitcoin transaction id. A click opens its page on mempool.space in the browser. */
function BtcTx({ tx, network }: { tx: string; network: string }) {
  const url = bitcoinTx(tx, network);
  const shown = `${tx.slice(0, 12)}…${tx.slice(-10)}`;
  return (
    <div className="flow-tx">
      <span>Bitcoin transaction</span>
      {url ? (
        <>
          <code title={tx}>{shown}</code>
          <button className="flow-open" type="button" title="Opens mempool.space in your browser" onClick={() => void openExternal(url).catch(() => {})}>
            View on mempool.space ↗
          </button>
        </>
      ) : (
        <code title={tx}>{shown}</code>
      )}
    </div>
  );
}

/** One deposit or withdrawal: its stage, what is happening, and its transaction on the other chain. */
function FlowRow({ r, ethChain }: { r: Row; ethChain?: number }) {
  return (
      <div className={`flow-row ${r.tone}`}>
        <div className="flow-top">
          <div className="flow-title">{r.title}</div>
          <div className="flow-amount">{r.amount}</div>
        </div>
        <div className="flow-steps" role="progressbar" aria-valuemin={0} aria-valuemax={r.steps} aria-valuenow={r.tone === "ok" ? r.steps : r.step}>
          {Array.from({ length: r.steps }, (_, i) => (
            <span key={i} className={i < r.step - 1 || r.tone === "ok" ? "done" : i === r.step - 1 ? "now" : ""} />
          ))}
        </div>
        <div className="flow-detail">
          {r.tone === "wait" && <span className="flow-step">Step {r.step} of {r.steps}</span>}
          {r.detail}
        </div>
        {r.note && <div className="flow-note">{r.note}</div>}
        {r.ethTx && <EthTx tx={r.ethTx} label={r.ethTxLabel ?? "Ethereum transaction"} chain={ethChain} />}
        {r.btcTx && <BtcTx tx={r.btcTx} network={r.btcNetwork ?? ""} />}
        {r.actions && <div className="flow-actions">{r.actions}</div>}
      </div>
  );
}

/** A finished transfer, for History to place among its other rows by time. */
export interface FinishedFlow {
  key: string;
  /** Unix seconds, or 0 when not known. */
  when: number;
  node: ReactNode;
  /** What it shows as its amount, e.g. "+98 zUSDT": History drops its own row for the same credit. */
  amount: string;
}

/**
 * Transfers to and from other chains, each with the stage it is at: deposits of a token from
 * Ethereum, withdrawals to Ethereum, BTC turned into zBTC and zBTC sent back to Bitcoin.
 * Anything that can be done about a stuck one is a button on its own row.
 */
export default function BridgeActivity({
  active,
  onChanged,
  onFinished,
}: {
  active: boolean;
  onChanged?: (msg: string) => void;
  /** Receives the finished transfers; this section then lists only what is under way or needs a click. */
  onFinished?: (rows: FinishedFlow[]) => void;
}) {
  const [deposits, setDeposits] = useState<UsdtDepositSeen[]>([]);
  const [finalized, setFinalized] = useState<number | null>(null);
  const [redeems, setRedeems] = useState<UsdtRedeem[]>([]);
  const [btcIn, setBtcIn] = useState<PendingDeposit[]>([]);
  const [btcOut, setBtcOut] = useState<PendingRedeem[]>([]);
  const [maturing, setMaturing] = useState(0);
  const [ethChain, setEthChain] = useState<number | undefined>(undefined);
  const [btcSeen, setBtcSeen] = useState<BtcReceived | null>(null);
  const [btcErr, setBtcErr] = useState("");
  /** The Bitcoin payment whose "turn into zBTC" form is open, by row key. */
  const [converting, setConverting] = useState("");
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null);

  const load = useCallback(() => {
    usdtDepositAddress()
      .then((d) => {
        setDeposits(d.deposits);
        if (d.finalized_block) setFinalized(d.finalized_block);
      })
      .catch(() => {});
    usdtRedeems().then(setRedeems).catch(() => {});
    usdtInfo().then((i) => setEthChain(i.eth_chain_id)).catch(() => {});
    call<PendingDeposit[]>("list_pending_deposits").then(setBtcIn).catch(() => {});
    call<PendingRedeem[]>("list_pending_redeems").then(setBtcOut).catch(() => {});
    call<BridgeStatus>("bridge_status", { withBtc: false }).then((s) => setMaturing(s.zbtc_maturing ?? 0)).catch(() => {});
    // Two requests to the Esplora server about the one deposit address.
    call<BtcReceived>("btc_received")
      .then((r) => {
        setBtcSeen(r);
        setBtcErr(r.error);
      })
      .catch((e) => setBtcErr(String(e instanceof Error ? e.message : e)));
  }, []);

  useEffect(() => {
    if (!active) return;
    load();
    const t = setInterval(load, 15_000);
    return () => clearInterval(t);
  }, [active, load]);

  async function act(tag: string, run: () => Promise<string>) {
    setBusy(tag);
    setMsg(null);
    try {
      setMsg({ text: await run(), ok: true });
      load();
    } catch (e) {
      setMsg({ text: String(e instanceof Error ? e.message : e), ok: false });
    } finally {
      setBusy("");
    }
  }

  const rows: Row[] = [];
  // Bitcoin that reached the deposit address: on its way, or arrived in the last day.
  for (const p of [...(btcSeen?.payments ?? [])].reverse()) {
    const arrived = p.block_height != null;
    // On its way, still here as BTC, or seen in the last day.
    if (arrived && p.spent && Date.now() / 1000 - p.first_seen > 86_400) continue;
    if (arrived && !p.spent && Date.now() / 1000 - p.first_seen > 30 * 86_400) continue;
    rows.push({
      key: `bp:${p.txid}:${p.vout}`,
      when: p.first_seen,
      title: "Bitcoin received",
      amount: `+${btcAmt(p.sats)} BTC`,
      steps: 2,
      step: arrived ? 2 : 1,
      tone: arrived ? "ok" : "wait",
      detail: !arrived
        ? "Seen on Bitcoin. Waiting for its first confirmation, about 10 minutes"
        : p.spent
          ? "Arrived, and since moved on from your Bitcoin address"
          : `In this wallet as BTC, confirmed in Bitcoin block ${p.block_height!.toLocaleString()}`,
      note: arrived && !p.spent ? "It is plain BTC for now. Turn it into zBTC to hold and send it privately." : undefined,
      btcTx: p.txid,
      btcNetwork: btcSeen?.network,
      actions: !arrived || p.spent ? undefined : converting === `bp:${p.txid}:${p.vout}` ? (
        <div className="flow-convert">
          <BtcToZbtc
            receivedSats={p.sats}
            onDone={(m) => {
              setConverting("");
              onChanged?.(m);
              load();
            }}
          />
          <button className="btn-link" onClick={() => setConverting("")}>Not now</button>
        </div>
      ) : (
        <button className="btn-primary" onClick={() => setConverting(`bp:${p.txid}:${p.vout}`)}>Turn into zBTC</button>
      ),
    });
  }
  // The newest conversion first.
  for (const d of [...btcIn].sort((x, y) => y.index - x.index)) {
    const tag = `bd:${d.index}`;
    rows.push({
      key: tag,
      when: d.started_at || undefined,
      title: "BTC to zBTC",
      amount: `+${btcAmt(d.value_sats)} zBTC`,
      steps: 4,
      step: d.funded ? 2 : 1,
      tone: d.refund_txid ? "bad" : "wait",
      detail: d.refund_txid
        ? `Refund sent (${d.refund_txid.slice(0, 12)}…). The BTC returns once Bitcoin confirms it`
        : !d.funded
          ? "The Bitcoin payment was never sent. No BTC left this wallet"
          : d.refundable
            ? "This did not complete in time. Your BTC is still locked on Bitcoin and you can take it back"
            : d.confs && d.confs[0] < d.confs[1]
              ? `Waiting for Bitcoin to confirm it: ${d.confs[0]} of ${d.confs[1]} confirmations, about ${(d.confs[1] - d.confs[0]) * 10} minutes left`
              : d.confs
                ? "Confirmed on Bitcoin. Making your zBTC"
                : "Sent on Bitcoin. Waiting for confirmations, about 10 minutes each",
      note: d.funded && !d.refund_txid && !d.refundable && d.btc_locktime > 0 ? `Nothing to do but wait. As a safety net, the BTC can be taken back from Bitcoin block ${d.btc_locktime.toLocaleString()} if this never completes.` : undefined,
      btcTx: d.funding_txid || undefined,
      btcNetwork: btcSeen?.network,
      actions: d.refund_txid || (d.funded && !d.refundable) ? undefined : d.funded ? (
        <button className="btn-secondary" disabled={busy !== ""} onClick={() => act(tag, async () => `Refund sent: ${await call<string>("bridge_refund_deposit", { index: d.index })}. The BTC returns once it confirms.`)}>
          {busy === tag ? "Refunding…" : "Refund the BTC"}
        </button>
      ) : (
        <button className="btn-secondary" disabled={busy !== ""} onClick={() => act(tag, () => call<string>("bridge_dismiss_unfunded_deposit", { index: d.index }))}>
          {busy === tag ? "Removing…" : "Remove"}
        </button>
      ),
    });
  }
  if (maturing > 0) {
    rows.push({
      key: "maturing",
      title: "BTC to zBTC",
      amount: `+${btcAmt(maturing)} zBTC`,
      steps: 4,
      step: 3,
      tone: "wait",
      detail: "zBTC made. It can be spent once Bitcoin has buried the deposit deep enough, which can take a few hours",
    });
  }
  for (const r of btcOut) {
    const tag = `br:${r.index}`;
    const failed = r.claim_error || r.burn_error;
    rows.push({
      key: tag,
      title: r.payout_to ? `BTC to ${short(r.payout_to)}` : "zBTC to BTC",
      amount: `−${btcAmt(Number(r.value_sats))} zBTC`,
      steps: 4,
      step: !r.escrow_id_hex ? 1 : r.payout_txid ? 4 : r.funded ? 3 : 2,
      tone: failed ? "bad" : "wait",
      detail: r.claim_error
        ? `The Bitcoin payout was rejected: ${r.claim_error.slice(0, 120)}`
        : r.burn_error
          ? `Locking the zBTC failed: ${r.burn_error.slice(0, 120)}`
          : !r.escrow_id_hex
            ? "Locking your zBTC"
            : r.payout_txid
              ? "Paid out on Bitcoin. Waiting for Bitcoin to confirm it, about 10 minutes"
              : r.funded
              ? r.confs && r.confs[0] < r.confs[1]
                ? `Bitcoin set aside for you. Waiting for Bitcoin to confirm it: ${r.confs[0]} of ${r.confs[1]} confirmations, about ${(r.confs[1] - r.confs[0]) * 10} minutes left`
                : r.confs
                  ? "Confirmed on Bitcoin. Paying it out to your address"
                  : "Bitcoin set aside for you. Waiting for confirmations, about 10 minutes each"
              : "Waiting for the bridge to set the Bitcoin aside. This usually takes a few minutes",
      note: failed
        ? undefined
        : r.payout_txid
          ? "The Bitcoin is on its way to your address. Nothing more to do."
          : r.funded
          ? "Nothing to do but wait. Keep the wallet open: it collects the Bitcoin once it is confirmed."
          : r.zc_timeout > 0
            ? `As a safety net, your zBTC comes back by itself at ZCrypt block ${r.zc_timeout.toLocaleString()} if the bridge never does.`
            : undefined,
      btcTx: r.payout_txid || r.funding_txid || undefined,
      btcNetwork: btcSeen?.network,
      actions: r.claim_error ? (
        <button className="btn-secondary" disabled={busy !== ""} onClick={() => act(tag, () => call<string>("bridge_retry_redeem_claim", { index: r.index }))}>
          {busy === tag ? "Trying…" : "Try the payout again"}
        </button>
      ) : undefined,
    });
  }
  const dep = deposits.map((x) => depositRow(x, finalized));
  const red = redeems.map(redeemRow);
  const moving = [...dep, ...red].filter((r) => r.tone !== "ok");
  const finished = [...red.filter((r) => r.tone === "ok").slice(0, 3), ...dep.filter((r) => r.tone === "ok").slice(0, 3)];
  rows.push(...moving, ...finished);
  // One list, newest first, whatever kind of transfer it is.
  const now = Date.now() / 1000;
  rows.sort((x, y) => (y.when ?? now) - (x.when ?? now));
  const btcTrouble = btcErr && (
    <div className="flow-note">
      {/429/.test(btcErr) ? "The Bitcoin server is limiting requests, so new Bitcoin payments may show late. Trying again in a few minutes." : `Could not look for new Bitcoin payments: ${btcErr}. Trying again.`}
    </div>
  );
  // Finished transfers belong in the list below, in order of time. Only what is still
  // moving, failed, or waiting for a click stays up here.
  const done = onFinished ? rows.filter((r) => r.tone === "ok" && !r.actions) : [];
  const live = onFinished ? rows.filter((r) => !(r.tone === "ok" && !r.actions)) : rows;
  const doneSig = done.map((r) => `${r.key}@${Math.round((r.when ?? 0) / 600)}:${r.detail}`).join("|") + `#${ethChain ?? ""}`;
  useEffect(() => {
    onFinished?.(done.map((r) => ({ key: r.key, when: r.when ?? 0, amount: r.amount, node: <FlowRow key={r.key} r={r} ethChain={ethChain} /> })));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [doneSig]);
  rows.length = 0;
  rows.push(...live);
  if (rows.length === 0) return btcTrouble ? <div className="flow">{btcTrouble}</div> : null;
  const hasBitcoin = btcIn.length > 0 || btcOut.length > 0;

  return (
    <div className="flow">
      <h3>In progress</h3>
      {rows.map((r) => (
        <FlowRow key={r.key} r={r} ethChain={ethChain} />
      ))}
      {btcTrouble}
      {hasBitcoin && (
        <div className="flow-actions">
          <button
            className="btn-link"
            disabled={busy !== ""}
            title="Compares this wallet with the chain and finishes or clears a Bitcoin transfer that stopped"
            onClick={() => act("recover", async () => (await call<{ message: string }>("bridge_recover")).message)}
          >
            {busy === "recover" ? "Checking…" : "Something stuck? Check and fix Bitcoin transfers"}
          </button>
        </div>
      )}
      {msg && <div className={`msg ${msg.ok ? "ok" : "err"}`}>{msg.text}</div>}
    </div>
  );
}
