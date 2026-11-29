import { ReactNode, useCallback, useEffect, useState } from "react";
import { call, etherscanTx, fmtAsset, openExternal, usdtDepositAddress, usdtDepositStage, usdtInfo, usdtRedeems, type UsdtDepositSeen, type UsdtRedeem } from "../lib/api";

interface PendingDeposit {
  index: number;
  value_sats: number;
  btc_locktime: number;
  funded: boolean;
  refund_txid: string | null;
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
}
interface BridgeStatus {
  zbtc_maturing: number;
}

type Tone = "wait" | "ok" | "bad";
interface Row {
  key: string;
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
}

const short = (a: string) => (a.length > 16 ? `${a.slice(0, 8)}…${a.slice(-6)}` : a);
const btcAmt = (sats: number) => fmtAsset(sats, 8);

function depositRow(x: UsdtDepositSeen): Row {
  const st = usdtDepositStage(x, x.ticker);
  return {
    key: `ud:${x.tx}:${x.log_index}`,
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
  const base = { key: `ur:${r.index}`, title: `${sym} to ${short(r.to)}`, amount: `−${fmtAsset(r.amount, d)} ${coin}`, steps: 5, note: r.note && !r.done ? r.note : undefined, ethTx: r.eth_tx || r.eth_lock_tx || undefined, ethTxLabel: r.eth_tx ? "Ethereum payout" : "Set aside on Ethereum" };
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
        <button className="btn-link" type="button" title={`${hex}\nOpens Etherscan in your browser`} onClick={() => void openExternal(url).catch(() => {})}>
          {shown} ↗
        </button>
      ) : (
        <code title={hex}>{shown}</code>
      )}
    </div>
  );
}

/**
 * Transfers to and from other chains, each with the stage it is at: deposits of a token from
 * Ethereum, withdrawals to Ethereum, BTC turned into zBTC and zBTC sent back to Bitcoin.
 * Anything that can be done about a stuck one is a button on its own row.
 */
export default function BridgeActivity({ active }: { active: boolean }) {
  const [deposits, setDeposits] = useState<UsdtDepositSeen[]>([]);
  const [redeems, setRedeems] = useState<UsdtRedeem[]>([]);
  const [btcIn, setBtcIn] = useState<PendingDeposit[]>([]);
  const [btcOut, setBtcOut] = useState<PendingRedeem[]>([]);
  const [maturing, setMaturing] = useState(0);
  const [ethChain, setEthChain] = useState<number | undefined>(undefined);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null);

  const load = useCallback(() => {
    usdtDepositAddress().then((d) => setDeposits(d.deposits)).catch(() => {});
    usdtRedeems().then(setRedeems).catch(() => {});
    usdtInfo().then((i) => setEthChain(i.eth_chain_id)).catch(() => {});
    call<PendingDeposit[]>("list_pending_deposits").then(setBtcIn).catch(() => {});
    call<PendingRedeem[]>("list_pending_redeems").then(setBtcOut).catch(() => {});
    call<BridgeStatus>("bridge_status", { withBtc: false }).then((s) => setMaturing(s.zbtc_maturing ?? 0)).catch(() => {});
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
  for (const d of btcIn) {
    const tag = `bd:${d.index}`;
    rows.push({
      key: tag,
      title: "BTC to zBTC",
      amount: `+${btcAmt(d.value_sats)} zBTC`,
      steps: 4,
      step: d.funded ? 2 : 1,
      tone: d.refund_txid ? "bad" : "wait",
      detail: d.refund_txid
        ? `Refund sent (${d.refund_txid.slice(0, 12)}…). The BTC returns once Bitcoin confirms it`
        : d.funded
          ? `BTC locked on Bitcoin. Making your zBTC${d.btc_locktime > 0 ? `. Refundable from Bitcoin block ${d.btc_locktime.toLocaleString()}` : ""}`
          : "The Bitcoin payment was never sent. No BTC left this wallet",
      actions: d.refund_txid ? undefined : d.funded ? (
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
      step: !r.escrow_id_hex ? 1 : r.funded ? 3 : 2,
      tone: failed ? "bad" : "wait",
      detail: r.claim_error
        ? `The Bitcoin payout was rejected: ${r.claim_error.slice(0, 120)}`
        : r.burn_error
          ? `Locking the zBTC failed: ${r.burn_error.slice(0, 120)}`
          : !r.escrow_id_hex
            ? "Locking your zBTC"
            : r.funded
              ? "Bitcoin set aside for you. Waiting for it to confirm, then it is paid out"
              : `Waiting for the bridge to set the Bitcoin aside${r.zc_timeout > 0 ? `. If it does not, your zBTC comes back at block ${r.zc_timeout.toLocaleString()}` : ""}`,
      actions: r.claim_error ? (
        <button className="btn-secondary" disabled={busy !== ""} onClick={() => act(tag, () => call<string>("bridge_retry_redeem_claim", { index: r.index }))}>
          {busy === tag ? "Trying…" : "Try the payout again"}
        </button>
      ) : undefined,
    });
  }
  // Tokens: the ones on their way first, then what finished most recently.
  const dep = deposits.map(depositRow);
  const red = redeems.map(redeemRow);
  const moving = [...dep, ...red].filter((r) => r.tone !== "ok");
  const finished = [...red.filter((r) => r.tone === "ok").slice(0, 3), ...dep.filter((r) => r.tone === "ok").slice(0, 3)];
  rows.push(...moving, ...finished);

  if (rows.length === 0) return null;
  const hasBitcoin = btcIn.length > 0 || btcOut.length > 0;

  return (
    <div className="flow">
      <h3>Deposits and withdrawals</h3>
      {rows.map((r) => (
        <div className={`flow-row ${r.tone}`} key={r.key}>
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
          {r.actions && <div className="flow-actions">{r.actions}</div>}
        </div>
      ))}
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
