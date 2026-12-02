import { useEffect, useRef, useState } from "react";
import { fmtAsset, usdtInfo, type UsdtInfo } from "../lib/api";
import { Banner, Segmented, Sheet, Spinner } from "./ui";

/**
 * What a deposit from Ethereum costs, per token (USDT first). The address itself is shown
 * by the Receive screen, like every other address, and the deposits are rows in History.
 */
export default function DepositSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [info, setInfo] = useState<UsdtInfo | null>(null);
  /** The coin picked, by ticker. Empty for the first one the wallet offers. */
  const [token, setToken] = useState("");
  const tokenRef = useRef(token);
  tokenRef.current = token;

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

  const sym = info?.symbol || "USDT";
  const coin = info?.ticker || "zUSDT";
  const amt = (base: number) => fmtAsset(base, info?.decimals ?? 6);

  return (
    <Sheet open={open} onClose={onClose} title="Deposit fees">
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

          <p className="m-hint" style={{ marginTop: 16 }}>Your deposits and how far along each one is are in <b>History</b>.</p>
        </>
      )}
    </Sheet>
  );
}
