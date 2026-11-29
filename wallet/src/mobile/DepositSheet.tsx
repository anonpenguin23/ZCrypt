import { useCallback, useEffect, useRef, useState } from "react";
import { fmtAsset, usdtDepositAddress, usdtDepositStage, usdtInfo, type UsdtDeposit, type UsdtInfo } from "../lib/api";
import { Banner, Icon, Segmented, Sheet, Spinner } from "./ui";

/**
 * What a deposit from Ethereum costs and the deposits made so far, per token (USDT first).
 * The address itself is shown by the Receive screen, like every other address.
 */
export default function DepositSheet({ open, onClose, onArrived }: { open: boolean; onClose: () => void; onArrived: (msg: string) => void }) {
  const [info, setInfo] = useState<UsdtInfo | null>(null);
  /** The coin picked, by ticker. Empty for the first one the wallet offers. */
  const [token, setToken] = useState("");
  const tokenRef = useRef(token);
  tokenRef.current = token;
  const [dep, setDep] = useState<UsdtDeposit | null>(null);
  const [depErr, setDepErr] = useState("");
  const told = useRef<Set<string>>(new Set());
  const loaded = useRef(false);
  const onArrivedRef = useRef(onArrived);
  onArrivedRef.current = onArrived;

  useEffect(() => {
    if (!open) return;
    const asked = token;
    usdtInfo(asked || undefined)
      .then((i) => {
        // An answer for a coin the user has since switched away from is dropped.
        if (tokenRef.current === asked) setInfo(i);
      })
      .catch((e) => setInfo({ available: false, reason: String(e), tokens: [], ticker: "", symbol: "", decimals: 6, asset_id: "", min_amount: 0, mint_fee: 0, redeem_fee: 0, balance: 0 }));
  }, [open, token]);

  const loadDeposit = useCallback(() => {
    usdtDepositAddress()
      .then((d) => {
        setDep(d);
        setDepErr("");
        for (const x of d.deposits) {
          const key = `${x.tx}:${x.log_index}`;
          if (x.status === "minted" && !told.current.has(key)) {
            told.current.add(key);
            // Deposits that had arrived before this sheet opened are not news.
            if (loaded.current) onArrivedRef.current(`Your ${x.symbol} deposit arrived as ${x.ticker}`);
          }
        }
        loaded.current = true;
      })
      .catch((e) => setDepErr(String(e instanceof Error ? e.message : e)));
  }, []);

  // While a deposit is on its way the list is refreshed more often.
  const bridgeUp = (info?.tokens.length ?? 0) > 0;
  const waiting = !!dep?.deposits.some((x) => x.status !== "minted" && x.status !== "too_small");
  useEffect(() => {
    if (!open || !bridgeUp) return;
    loadDeposit();
    const t = setInterval(loadDeposit, waiting ? 15_000 : 30_000);
    return () => clearInterval(t);
  }, [open, bridgeUp, waiting, loadDeposit]);

  const sym = info?.symbol || "USDT";
  const coin = info?.ticker || "zUSDT";
  const amt = (base: number) => fmtAsset(base, info?.decimals ?? 6);
  const deposits = dep ? dep.deposits.filter((x) => x.ticker === coin) : [];

  return (
    <Sheet open={open} onClose={onClose} title="Fees and deposits">
      {!info && (
        <div className="m-dep-wait">
          <Spinner />
        </div>
      )}
      {info && info.tokens.length === 0 && <Banner tone="warn">Deposits are not available on this network yet.</Banner>}
      {info && info.tokens.length > 1 && (
        <Segmented options={info.tokens.map((t) => ({ value: t.ticker, label: t.symbol }))} value={coin} onChange={(v) => setToken(v)} />
      )}
      {info && info.tokens.length > 0 && !info.available && (
        <div style={{ marginTop: 14 }}>
          <Banner tone="warn">
            {sym} cannot be deposited right now: {info.reason}
          </Banner>
        </div>
      )}
      {info && info.available && (
        <>
          <p className="m-hint" style={{ marginTop: 14, fontSize: 15, color: "var(--text)" }}>
            {sym} sent to your address arrives in this wallet as <b>{coin}</b>.
          </p>
          <div className="m-dep-facts">
            <div>
              <span>Smallest deposit</span>
              <b>{amt(info.min_amount)} {sym}</b>
            </div>
            <div>
              <span>Fee per deposit</span>
              <b>{amt(info.mint_fee)} {sym}</b>
            </div>
            <div>
              <span>Arrives</span>
              <b>About 15 minutes</b>
            </div>
          </div>

          <div className="m-section">Your {sym} deposits</div>
          {depErr && <p className="m-hint">Could not load: {depErr}</p>}
          {!dep && !depErr && (
            <div className="m-dep-wait">
              <Spinner />
            </div>
          )}
          {dep && deposits.length === 0 && <p className="m-hint">No deposits yet. Your address stays the same: use it as often as you like.</p>}
          {deposits.length > 0 && (
            <div className="m-list">
              {deposits.map((x) => {
                const st = usdtDepositStage(x, coin);
                const done = st.step === 3;
                return (
                  <div className="m-row" key={`${x.tx}:${x.log_index}`}>
                    <span className={`m-avatar ${done ? "ok" : st.step === 0 ? "bad" : "soft"}`}>{done ? <Icon name="check" size={18} stroke={2.4} /> : st.step === 0 ? "!" : <Spinner />}</span>
                    <div className="grow">
                      <div className="primary">{st.title}</div>
                      <div className="secondary">{st.step > 0 && st.step < 3 ? `Step ${st.step} of 3. ` : ""}{st.detail}</div>
                    </div>
                    <div className="end m-num">
                      <div className="primary">+{amt(x.value)}</div>
                      <div className="secondary">{coin}</div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </Sheet>
  );
}
