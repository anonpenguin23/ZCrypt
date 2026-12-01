import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { call, fmtAsset, toBaseAsset } from "../lib/api";

/**
 * Turn BTC held by this wallet into zBTC: an amount, the most that fits, and the progress
 * of the lock on Bitcoin while it runs. Used wherever the wallet shows its Bitcoin.
 */
/** Left out of a filled-in amount so the Bitcoin network fee, which is paid on top, has something to come from. */
const FEE_ROOM_SATS = 2_000;

export default function BtcToZbtc({ onDone, onHistory, receivedSats }: { onDone: (msg: string) => void; onHistory?: () => void; /** The payment this form was opened from. */ receivedSats?: number }) {
  const [amount, setAmount] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [progress, setProgress] = useState<{ percent: number; phase: string } | null>(null);

  useEffect(() => {
    const un = listen<{ percent: number; phase: string }>("swap-progress", (e) => setProgress(e.payload));
    return () => {
      un.then((f) => f()).catch(() => {});
    };
  }, []);

  // A changed reserve key is refused by the backend. The new key is offered for explicit
  // acceptance only when the error is of that kind (it names the key in parentheses).
  const reserveKeyOffer = err.includes("RESERVE-KEY-CHANGED") ? (err.match(/reserve key \(([0-9a-f]{66})\)/)?.[1] ?? "") : "";

  /** Fill in the payment that just arrived, less room for the fee. Nothing is looked up. */
  function max() {
    setErr("");
    const sats = (receivedSats ?? 0) - FEE_ROOM_SATS;
    if (sats <= 0) return setErr("This payment is too small to turn into zBTC after the Bitcoin network fee.");
    setAmount(fmtAsset(sats, 8).replace(/,/g, ""));
  }

  async function run() {
    setErr("");
    let sats = 0;
    try {
      sats = toBaseAsset(amount, 8);
    } catch {
      /* reported below */
    }
    if (sats <= 0) return setErr("Enter a BTC amount.");
    setBusy(true);
    setProgress({ percent: 0, phase: "Starting…" });
    try {
      await call<number>("swap_shield_btc", { zbtcAmount: sats, btc: amount.trim() });
      onDone(`${amount.trim()} BTC is now zBTC`);
      setAmount("");
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e));
    } finally {
      setBusy(false);
      setTimeout(() => setProgress(null), 1200);
    }
  }

  return (
    <div className="btc2z">
      <div className="btc2z-row">
        <input value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" placeholder="Amount in BTC" disabled={busy} aria-label="Amount of BTC to turn into zBTC" />
        {!!receivedSats && <button className="btn-link" type="button" disabled={busy} onClick={max}>Max</button>}
      </div>
      {err && <div className="msg err">{err.replace("RESERVE-KEY-CHANGED: ", "")}</div>}
      {reserveKeyOffer && (
        <button
          className="btn-link"
          type="button"
          onClick={() =>
            call<boolean>("bridge_accept_reserve_key", { pkHex: reserveKeyOffer })
              .then(() => setErr(""))
              .catch((e) => setErr(String(e)))
          }
        >
          I have confirmed the rotation: trust the new reserve key
        </button>
      )}
      {progress && (
        <div className="flow-live">
          <div className="flow-live-head">
            <span>{progress.phase}</span>
            <span>{progress.percent}%</span>
          </div>
          <div className="flow-bar">
            <div className="flow-bar-fill" style={{ width: `${progress.percent}%` }} />
          </div>
        </div>
      )}
      <button className="btn-primary btn-block" type="button" disabled={busy} onClick={run}>
        {busy ? "Turning BTC into zBTC…" : "Turn into zBTC"}
      </button>
      <div className="btc2z-fine">
        Locks this much of your BTC on Bitcoin and gives you the same amount of private zBTC. The Bitcoin network fee is paid on top.{!!receivedSats && ` Max is the ${fmtAsset(receivedSats, 8)} BTC you received less ${fmtAsset(FEE_ROOM_SATS, 8)} BTC kept back for that fee; type a different amount to turn in more or less.`} Keep the wallet open while it runs.
        {onHistory && (
          <>
            {" "}
            <button className="btn-link" type="button" onClick={onHistory}>Follow it in History</button>
          </>
        )}
      </div>
    </div>
  );
}
