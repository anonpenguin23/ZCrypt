import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { call, toBaseAsset } from "../lib/api";
import AssetSwap from "./AssetSwap";
import Usdt from "./Usdt";

interface Status {
  btc_connected: boolean;
  btc_balance: number;
  /** Whether the Bitcoin side was queried at all (only on explicit request). */
  btc_checked: boolean;
  zbtc_asset: number;
  /** Spendable zBTC (matured — in the on-chain tree). */
  zbtc_balance: number;
  /** Freshly-shielded zBTC still MATURING (held out of the spendable pool by the
   *  deep-reorg defense until its BTC deposit is buried past reorg risk). */
  zbtc_maturing: number;
  btc_network: string;
  deposit_address: string;
  lp_address: string;
}

interface Progress {
  percent: number;
  phase: string;
}

interface PendingDeposit {
  index: number;
  value_sats: number;
  asset_id: string;
  btc_locktime: number;
  funded: boolean;
  refund_txid: string | null;
  started: number;
}

interface PendingRedeem {
  index: number;
  value_sats: string;
  escrow_id_hex: string | null;
  zc_timeout: number;
  funded: boolean;
  burn_error: string | null;
  claim_error: string | null;
  started: number;
}

/** 1 zBTC = 100,000,000 base units (8 decimals, like BTC). */
const ZBTC_BASE = 100_000_000;
const zfmt = (base: number) => (base / ZBTC_BASE).toLocaleString(undefined, { maximumFractionDigits: 8 });

type Tab = "shield" | "redeem";
type Surface = "bitcoin" | "usdt" | "swap";

export default function Bridge({
  active,
  onSwapped,
}: {
  active: boolean;
  onSwapped: (msg: string) => void;
}) {
  const [status, setStatus] = useState<Status | null>(null);
  const [surface, setSurface] = useState<Surface>("bitcoin");
  const [tab, setTab] = useState<Tab>("shield");
  const [shieldAmt, setShieldAmt] = useState("0.05");
  const [redeemAmt, setRedeemAmt] = useState("0.05");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [progress, setProgress] = useState<Progress | null>(null);
  // A changed reserve key is refused by the backend. The new key is offered for explicit
  // acceptance only when the error is of that kind (it names the key in parentheses).
  const reserveKeyOffer = err.includes("RESERVE-KEY-CHANGED") ? (err.match(/reserve key \(([0-9a-f]{66})\)/)?.[1] ?? "") : "";
  async function acceptReserveKey(pk: string) {
    try {
      await call<boolean>("bridge_accept_reserve_key", { pkHex: pk });
      setErr("");
    } catch (e) {
      setErr(String(e));
    }
  }
  const [fixMsg, setFixMsg] = useState("");
  const [pendingDeposits, setPendingDeposits] = useState<PendingDeposit[]>([]);
  const [pendingRedeems, setPendingRedeems] = useState<PendingRedeem[]>([]);

  // `withBtc` = also ask the Esplora server for the Bitcoin balance. Off for every
  // automatic refresh: a hosted Esplora learns the deposit address of whoever asks, so
  // the Bitcoin side is only queried when the user clicks "Check Bitcoin".
  const load = useCallback(async (withBtc = false) => {
    try {
      setStatus(await call<Status>("bridge_status", { withBtc }));
    } catch {
      setStatus(null);
    }
    try {
      setPendingDeposits(await call<PendingDeposit[]>("list_pending_deposits"));
    } catch {
      setPendingDeposits([]);
    }
    try {
      setPendingRedeems(await call<PendingRedeem[]>("list_pending_redeems"));
    } catch {
      setPendingRedeems([]);
    }
  }, []);

  async function retryClaim(index: number) {
    setErr("");
    setFixMsg("");
    setBusy("retry");
    try {
      setFixMsg(await call<string>("bridge_retry_redeem_claim", { index }));
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  async function dismissDeposit(index: number) {
    setErr("");
    setFixMsg("");
    setBusy("dismiss");
    try {
      setFixMsg(await call<string>("bridge_dismiss_unfunded_deposit", { index }));
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  async function refundDeposit(index: number) {
    setErr("");
    setFixMsg("");
    setBusy("refund");
    try {
      const txid = await call<string>("bridge_refund_deposit", { index });
      setFixMsg(`Refund broadcast: ${txid}. The BTC returns to your wallet once it confirms.`);
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  useEffect(() => {
    if (active) load(false);
  }, [active, load]);

  // While any zBTC is maturing, relay fresh Bitcoin headers to the chain and refresh,
  // so the deposit's confirmations climb toward maturity and the coin becomes spendable.
  useEffect(() => {
    if (!active || !status || (status.zbtc_maturing ?? 0) <= 0) return;
    const t = setInterval(async () => {
      try {
        await call<string>("bridge_mature");
      } catch {
        /* best-effort */
      }
      await load(false);
    }, 15_000);
    return () => clearInterval(t);
  }, [active, status, load]);

  // Live swap progress: the backend emits "swap-progress" as each atomic-swap step settles.
  useEffect(() => {
    const un = listen<Progress>("swap-progress", (e) => setProgress(e.payload));
    return () => {
      un.then((f) => f());
    };
  }, []);

  function switchTab(t: Tab) {
    setTab(t);
    setErr("");
    setFixMsg("");
  }

  async function recover() {
    setErr("");
    setFixMsg("");
    setBusy("recover");
    try {
      const r = await call<{ message: string }>("bridge_recover");
      setFixMsg(r.message);
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  async function init() {
    setErr("");
    setBusy("init");
    try {
      await call<number>("bridge_init");
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  async function shield() {
    setErr("");
    setFixMsg("");
    let sats: number;
    try {
      sats = toBaseAsset(shieldAmt, 8);
    } catch {
      return setErr("Enter a valid BTC amount to shield.");
    }
    if (sats <= 0) return setErr("Enter a BTC amount to shield.");
    setBusy("shield");
    setProgress({ percent: 0, phase: "Starting the atomic swap…" });
    try {
      // 1:1 peg — consensus-enforced (SPV: minted base units ≤ locked sats)
      await call<number>("swap_shield_btc", { zbtcAmount: sats, btc: shieldAmt.trim() });
      onSwapped(`Shielded ${shieldAmt.trim()} BTC → ${shieldAmt.trim()} zBTC`);
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
      setTimeout(() => setProgress(null), 1200);
    }
  }

  async function redeem() {
    setErr("");
    setFixMsg("");
    let sats: number;
    try {
      sats = toBaseAsset(redeemAmt, 8);
    } catch {
      return setErr("Enter a valid zBTC amount to redeem.");
    }
    if (sats <= 0) return setErr("Enter a zBTC amount to redeem.");
    setBusy("redeem");
    setProgress({ percent: 0, phase: "Starting the atomic swap…" });
    try {
      // The backend redeems in rounds when the balance is fragmented, each round
      // burning a small zBTC fee, so the amount actually redeemed can be a hair under
      // the request. Report what really went out (returned in base units).
      const redeemedBase = await call<number>("swap_redeem_btc", { btc: redeemAmt.trim() });
      const got = redeemedBase / ZBTC_BASE;
      const note = redeemedBase < sats ? " (per-round zBTC fees deducted)" : "";
      onSwapped(`Redeemed ${zfmt(redeemedBase)} zBTC → ${got.toFixed(8)} BTC${note}`);
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
      setTimeout(() => setProgress(null), 1200);
    }
  }

  function redeemMax() {
    if (!status) return;
    // Request the full balance: the backend drains it in as many rounds as needed and
    // returns the achievable amount (each round burns one fee), so we don't pre-subtract.
    const max = Math.max(0, status.zbtc_balance / ZBTC_BASE);
    setRedeemAmt(max.toFixed(8).replace(/\.?0+$/, ""));
  }

  const zbtcBal = status ? status.zbtc_balance / ZBTC_BASE : 0;

  return (
    <div>
      <h2 className="view-title">Bridge</h2>
      <div className="card" style={{ maxWidth: 620, margin: "0 auto" }}>
        <div className="seg seg-stack">
          <button
            className={`seg-btn ${surface === "bitcoin" ? "active" : ""}`}
            onClick={() => { setSurface("bitcoin"); setErr(""); }}
            disabled={busy !== ""}
          >
            Bitcoin <span className="seg-sub">BTC ⇄ zBTC</span>
          </button>
          <button
            className={`seg-btn ${surface === "usdt" ? "active" : ""}`}
            onClick={() => { setSurface("usdt"); setErr(""); }}
            disabled={busy !== ""}
          >
            USDT <span className="seg-sub">USDT ⇄ zUSDT</span>
          </button>
          <button
            className={`seg-btn ${surface === "swap" ? "active" : ""}`}
            onClick={() => { setSurface("swap"); setErr(""); }}
            disabled={busy !== ""}
          >
            Shielded swap <span className="seg-sub">asset ⇄ asset</span>
          </button>
        </div>

        {surface === "usdt" ? (
          <div style={{ marginTop: "1.1rem" }}>
            <Usdt active={active} onChanged={onSwapped} />
          </div>
        ) : surface === "swap" ? (
          <div style={{ marginTop: "1.1rem" }}>
            <AssetSwap active={active} />
          </div>
        ) : (
        <>
        <div className="bridge-stats" style={{ marginTop: "1.1rem" }}>
          <div className="bridge-stat">
            <span className="util">Bitcoin ({status?.btc_network ?? "…"})</span>
            <div className="reward-amount" style={{ fontSize: "1.5rem", color: "var(--color-cyan)" }}>
              {status?.btc_checked
                ? status.btc_connected
                  ? `${status.btc_balance.toFixed(8).replace(/0+$/, "").replace(/\.$/, ".0")} BTC`
                  : "— not connected"
                : "not checked"}
            </div>
            <button className="btn-secondary" style={{ marginTop: 6 }} onClick={() => load(true)} title="Asks your Esplora server about your wallet's addresses (reveals them to that server)">
              {status?.btc_checked ? "🔄 Re-check Bitcoin" : "Check Bitcoin"}
            </button>
          </div>
          <div className="bridge-stat">
            <span className="util">Shielded zBTC (spendable)</span>
            <div className="reward-amount" style={{ fontSize: "1.5rem" }}>
              {status ? `${zfmt(status.zbtc_balance)} zBTC` : "…"}
            </div>
          </div>
          <div
            className="bridge-stat"
            style={
              status && (status.zbtc_maturing ?? 0) > 0
                ? { borderColor: "var(--color-amber, #d99a00)", background: "rgba(217,154,0,0.06)" }
                : undefined
            }
          >
            <span className="util">Shielded zBTC (maturing)</span>
            <div
              className="reward-amount"
              style={{
                fontSize: "1.5rem",
                color:
                  status && (status.zbtc_maturing ?? 0) > 0
                    ? "var(--color-amber, #d99a00)"
                    : "var(--color-text-dim)",
              }}
            >
              {status ? `${(status.zbtc_maturing ?? 0) > 0 ? "⏳ " : ""}${zfmt(status.zbtc_maturing ?? 0)} zBTC` : "…"}
            </div>
          </div>
        </div>

        {status && (status.zbtc_maturing ?? 0) > 0 && (
          <div
            className="card"
            style={{ marginTop: "0.75rem", background: "var(--bg-grid)", borderLeft: "3px solid var(--color-amber, #d99a00)" }}
          >
            <div style={{ fontWeight: "bold" }}>
              ⏳ {zfmt(status.zbtc_maturing)} zBTC maturing
            </div>
            <div style={{ fontSize: "0.72rem", color: "var(--color-text-dim)", marginTop: 4 }}>
              Freshly-shielded zBTC is held out of the spendable pool until its Bitcoin
              deposit is buried past reorg risk (the deep-reorg defense) — so a chain
              reorg can still void it before it can be spent. It becomes spendable/redeemable
              automatically once the deposit matures (near-instant on regtest, up to ~a few
              hours on mainnet). This tab keeps relaying Bitcoin headers to advance it.
            </div>
          </div>
        )}

        {pendingDeposits.length > 0 && (
          <div className="card" style={{ marginTop: "0.75rem", background: "var(--bg-grid)", borderLeft: "3px solid var(--color-amber, #d99a00)" }}>
            <div style={{ fontWeight: "bold" }}>⏸ {pendingDeposits.length} BTC deposit(s) in flight</div>
            <div style={{ fontSize: "0.72rem", color: "var(--color-text-dim)", marginTop: 4 }}>
              A funded deposit locks BTC in a Bitcoin HTLC until its zBTC is minted. Diagnose resumes the
              mint while the lock holds, and Refund takes the BTC back once the lock block has passed.
              A deposit that never broadcast can be dismissed: no BTC left the wallet.
            </div>
            {pendingDeposits.map((d) => (
              <div key={d.index} style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6, fontSize: "0.8rem" }}>
                <span>#{d.index}: {zfmt(d.value_sats)} BTC</span>
                <span style={{ color: "var(--color-text-dim)" }}>
                  {d.funded ? "funded" : "no Bitcoin lock broadcast"}
                  {d.funded && d.btc_locktime > 0 ? ` · refundable from Bitcoin block ${d.btc_locktime}` : ""}
                  {d.refund_txid ? ` · refund sent ${d.refund_txid.slice(0, 12)}…` : ""}
                </span>
                <span className="spacer" />
                {d.funded && !d.refund_txid && (
                  <button className="btn-secondary" disabled={busy !== ""} onClick={() => refundDeposit(d.index)}>
                    {busy === "refund" ? "Refunding…" : "Refund"}
                  </button>
                )}
                {!d.funded && (
                  <button className="btn-secondary" disabled={busy !== ""} onClick={() => dismissDeposit(d.index)}>
                    {busy === "dismiss" ? "Dismissing…" : "Dismiss"}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}

        {pendingRedeems.length > 0 && (
          <div className="card" style={{ marginTop: "0.75rem", background: "var(--bg-grid)", borderLeft: "3px solid var(--color-amber, #d99a00)" }}>
            <div style={{ fontWeight: "bold" }}>⏸ {pendingRedeems.length} zBTC redeem(s) in flight</div>
            <div style={{ fontSize: "0.72rem", color: "var(--color-text-dim)", marginTop: 4 }}>
              Each burns zBTC into an escrow the operator pays BTC against. The wallet keeps checking in the
              background while unlocked; if the operator never pays, the zBTC comes back when the escrow expires.
            </div>
            {pendingRedeems.map((r) => (
              <div key={r.index} style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6, fontSize: "0.8rem", flexWrap: "wrap" }}>
                <span>#{r.index}: {zfmt(Number(r.value_sats))} zBTC</span>
                <span style={{ color: "var(--color-text-dim)" }}>
                  {r.escrow_id_hex ? (r.funded ? "operator BTC lock seen" : "waiting for the operator") : "burn not yet confirmed on the node"}
                  {r.zc_timeout > 0 ? ` · refunds at block ${r.zc_timeout}` : ""}
                  {r.burn_error ? ` · burn error: ${r.burn_error.slice(0, 80)}` : ""}
                  {r.claim_error ? ` · claim rejected: ${r.claim_error.slice(0, 80)}` : ""}
                </span>
                <span className="spacer" />
                {r.claim_error && (
                  <button className="btn-secondary" disabled={busy !== ""} onClick={() => retryClaim(r.index)}>
                    {busy === "retry" ? "Retrying…" : "Retry claim"}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}

        {status && status.zbtc_asset === 0 && (
          <div className="warn" style={{ marginTop: "1rem" }}>
            zBTC isn't registered on this chain yet.{" "}
            <button className="btn-link" disabled={busy !== ""} onClick={init}>
              {busy === "init" ? "Registering…" : "Register zBTC + seed pool"}
            </button>
          </div>
        )}

        {/* Direction tabs */}
        <div className="seg" style={{ marginTop: "1.3rem" }}>
          <button
            className={`seg-btn ${tab === "shield" ? "active" : ""}`}
            onClick={() => switchTab("shield")}
            disabled={busy !== ""}
          >
            ₿ → zBTC <span className="seg-sub">Shield</span>
          </button>
          <button
            className={`seg-btn ${tab === "redeem" ? "active" : ""}`}
            onClick={() => switchTab("redeem")}
            disabled={busy !== ""}
          >
            zBTC → ₿ <span className="seg-sub">Redeem</span>
          </button>
        </div>

        {tab === "shield" ? (
          <>
            <div className="field" style={{ marginTop: "1.2rem" }}>
              <label>Amount to shield (BTC)</label>
              <input
                value={shieldAmt}
                onChange={(e) => setShieldAmt(e.target.value)}
                inputMode="decimal"
                placeholder="0.05"
              />
              <div style={{ fontSize: "0.74rem", opacity: 0.6, marginTop: "0.3rem" }}>
                Locks this much BTC in an on-chain HTLC and mints the same amount of hidden zBTC (1:1).
              </div>
            </div>
            {err && <div className="msg err">{err.replace("RESERVE-KEY-CHANGED: ", "")}</div>}
            {reserveKeyOffer && (
              <button className="btn-link" onClick={() => void acceptReserveKey(reserveKeyOffer)}>
                I have confirmed the rotation: trust the new reserve key
              </button>
            )}
            {renderProgress(progress)}
            <button className="btn-primary btn-block" disabled={busy !== ""} onClick={shield}>
              {busy === "shield" ? "Swapping BTC → zBTC…" : "Shield BTC → zBTC"}
            </button>
          </>
        ) : (
          <>
            <div className="field" style={{ marginTop: "1.2rem" }}>
              <label>
                Amount to redeem (zBTC)
                <button
                  className="btn-link"
                  style={{ float: "right", fontSize: "0.72rem" }}
                  disabled={busy !== "" || !status}
                  onClick={redeemMax}
                >
                  Max {status ? `(${zfmt(status.zbtc_balance)})` : ""}
                </button>
              </label>
              <input
                value={redeemAmt}
                onChange={(e) => setRedeemAmt(e.target.value)}
                inputMode="decimal"
                placeholder="0.05"
              />
              <div style={{ fontSize: "0.74rem", opacity: 0.6, marginTop: "0.3rem" }}>
                Burns this much zBTC and releases the same amount of BTC (1:1). Any remaining zBTC stays
                in your wallet as change. You have <b>{zfmt(status?.zbtc_balance ?? 0)} zBTC</b> spendable.
              </div>
            </div>
            {err && <div className="msg err">{err.replace("RESERVE-KEY-CHANGED: ", "")}</div>}
            {reserveKeyOffer && (
              <button className="btn-link" onClick={() => void acceptReserveKey(reserveKeyOffer)}>
                I have confirmed the rotation: trust the new reserve key
              </button>
            )}
            {renderProgress(progress)}
            <button
              className="btn-primary btn-block"
              disabled={busy !== "" || zbtcBal <= 0}
              onClick={redeem}
            >
              {busy === "redeem" ? "Swapping zBTC → BTC…" : "Redeem zBTC → BTC"}
            </button>
          </>
        )}

        <div style={{ display: "flex", gap: "1rem", marginTop: "0.8rem", flexWrap: "wrap" }}>
          <button className="btn-link" disabled={busy !== ""} onClick={() => load()}>
            ↻ Refresh
          </button>
          <button
            className="btn-link"
            disabled={busy !== ""}
            onClick={recover}
            title="Reconcile zBTC with the chain and clear anything stuck"
          >
            {busy === "recover" ? "Checking…" : "🔧 Diagnose & fix a stuck swap"}
          </button>
        </div>
        {fixMsg && (
          <div className="msg ok" style={{ marginTop: "0.8rem", fontSize: "0.84rem" }}>
            {fixMsg}
          </div>
        )}

        <div className="warn" style={{ marginTop: "1rem" }}>
          Trustless cross-chain <b>atomic swap</b>: one SHA-256 hashlock settles a Bitcoin HTLC and a
          ZCrypt shield-HTLC escrow together — reveal the preimage to claim one leg and it unlocks the
          other, so neither side can take without giving. <b>Shield</b> locks BTC and mints hidden zBTC;
          <b> Redeem</b> burns a chosen amount of zBTC and releases the matching BTC, keeping the rest as
          change. Each step updates the progress bar as it settles on-chain. Requires bitcoind (regtest)
          + a node (Settings).
        </div>
        </>
        )}
      </div>
    </div>
  );
}

function renderProgress(progress: Progress | null) {
  if (!progress) return null;
  return (
    <div style={{ margin: "1rem 0" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          fontSize: "0.82rem",
          marginBottom: "0.35rem",
        }}
      >
        <span style={{ opacity: 0.85 }}>{progress.phase}</span>
        <span style={{ color: "var(--color-cyan)", fontVariantNumeric: "tabular-nums" }}>
          {progress.percent}%
        </span>
      </div>
      <div style={{ height: 8, borderRadius: 5, background: "rgba(255,255,255,0.08)", overflow: "hidden" }}>
        <div
          style={{
            height: "100%",
            width: `${progress.percent}%`,
            borderRadius: 5,
            background: "linear-gradient(90deg, var(--color-purple), var(--color-cyan))",
            transition: "width 0.4s ease",
          }}
        />
      </div>
    </div>
  );
}
