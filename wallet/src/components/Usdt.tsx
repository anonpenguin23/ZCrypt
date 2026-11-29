import { useCallback, useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import {
  copy,
  fmtAsset,
  usdtDepositAddress,
  usdtDepositStage,
  usdtInfo,
  usdtRedeem,
  usdtRedeemProgress,
  usdtRedeems,
  type UsdtDeposit,
  type UsdtInfo,
  type UsdtRedeem,
} from "../lib/api";

const short = (a: string) => (a.length > 16 ? `${a.slice(0, 8)}…${a.slice(-6)}` : a);

function toBase(s: string, d: number): number {
  const t = s.trim().replace(",", ".");
  if (!new RegExp(`^\\d*\\.?\\d{0,${d}}$`).test(t) || t === "" || t === ".") return NaN;
  return Math.round(parseFloat(t) * 10 ** d);
}

function redeemLine(r: UsdtRedeem): { text: string; tone: "wait" | "ok" | "bad" } {
  // A withdrawal recorded before the wallet offered more than one token is USDT.
  const sym = r.symbol || "USDT";
  const coin = r.ticker || "zUSDT";
  switch (r.status) {
    case "burning":
      return { text: `Locking your ${coin}`, tone: "wait" };
    case "waiting":
      return { text: `Waiting for the bridge to set the ${sym} aside`, tone: "wait" };
    case "locked":
      return { text: `${sym} set aside. Waiting for Ethereum to make it final (about 15 minutes)`, tone: "wait" };
    case "collecting":
      return { text: "Paying out", tone: "wait" };
    case "paid":
      return { text: `Paid: ${fmtAsset(r.receive, r.decimals || 6)} ${sym} sent`, tone: "ok" };
    case "released":
      return { text: `Not paid. Your ${coin} comes back at block ${r.timeout_height.toLocaleString()}`, tone: "bad" };
    case "refunded":
      return { text: `Not paid. Your ${coin} is back in this wallet`, tone: "bad" };
    default:
      return { text: r.status, tone: "wait" };
  }
}


/**
 * A token on Ethereum in, its coin out, and back (USDT and zUSDT first). Deposit shows this
 * wallet's own Ethereum address, the same one for every token; Withdraw burns the coin and
 * pays the token to any Ethereum address.
 */
export default function Usdt({ active, onChanged }: { active: boolean; onChanged: (msg: string) => void }) {
  const [info, setInfo] = useState<UsdtInfo | null>(null);
  /** The coin picked, by ticker. Empty until the wallet says which tokens it offers. */
  const [token, setToken] = useState("");
  const tokenRef = useRef(token);
  tokenRef.current = token;
  const [tab, setTab] = useState<"deposit" | "withdraw">("deposit");
  const [dep, setDep] = useState<UsdtDeposit | null>(null);
  const [depErr, setDepErr] = useState("");
  const [qr, setQr] = useState("");
  const [copied, setCopied] = useState(false);
  const [amount, setAmount] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [redeems, setRedeems] = useState<UsdtRedeem[]>([]);
  const onChangedRef = useRef(onChanged);
  onChangedRef.current = onChanged;
  const told = useRef<Set<string>>(new Set());
  const stepping = useRef(false);
  const depLoaded = useRef(false);

  const loadInfo = useCallback(() => {
    const asked = tokenRef.current;
    usdtInfo(asked || undefined)
      .then((i) => {
        // An answer for a token the user has since switched away from is dropped.
        if (tokenRef.current === asked) setInfo(i);
      })
      .catch((e) => setInfo({ available: false, reason: String(e), tokens: [], ticker: "", symbol: "", decimals: 6, asset_id: "", min_amount: 0, mint_fee: 0, redeem_fee: 0, balance: 0 }));
  }, []);

  const loadDeposit = useCallback(() => {
    usdtDepositAddress()
      .then((d) => {
        setDep(d);
        setDepErr("");
        for (const x of d.deposits) {
          const key = `d:${x.tx}:${x.log_index}`;
          if (x.status === "minted" && !told.current.has(key)) {
            told.current.add(key);
            // Deposits that had arrived before this screen opened are not news.
            if (depLoaded.current) onChangedRef.current(`Your ${x.symbol} deposit arrived as ${x.ticker}`);
          }
        }
        depLoaded.current = true;
      })
      .catch((e) => setDepErr(String(e)));
  }, []);

  const show = useCallback((list: UsdtRedeem[]) => {
    setRedeems(list);
    for (const r of list) {
      const key = `r:${r.index}`;
      if (r.status === "paid" && !told.current.has(key)) {
        told.current.add(key);
        onChangedRef.current(`${fmtAsset(r.receive, r.decimals || 6)} ${r.symbol || "USDT"} paid to ${short(r.to)}`);
      }
    }
  }, []);

  useEffect(() => {
    if (active) loadInfo();
  }, [active, token, loadInfo]);

  // The address and the lists do not depend on the token picked: they load once the bridge is there.
  const bridgeUp = (info?.tokens.length ?? 0) > 0;
  // While a deposit is on its way the list is refreshed twice as often.
  const waitingDep = !!dep?.deposits.some((x) => x.status !== "minted" && x.status !== "too_small");
  useEffect(() => {
    if (!active || !bridgeUp) return;
    loadDeposit();
    usdtRedeems().then((l) => {
      // Withdrawals that finished before this screen opened are not news.
      for (const r of l) if (r.done) told.current.add(`r:${r.index}`);
      setRedeems(l);
    }).catch(() => {});
    const t = setInterval(loadDeposit, waitingDep ? 15_000 : 30_000);
    return () => clearInterval(t);
  }, [active, bridgeUp, waitingDep, loadDeposit]);

  // While a withdrawal is unfinished, move it along every 15 seconds.
  const pending = redeems.some((r) => !r.done);
  useEffect(() => {
    if (!active || !pending) return;
    const tick = () => {
      if (stepping.current) return;
      stepping.current = true;
      usdtRedeemProgress().then(show).catch(() => {}).finally(() => {
        stepping.current = false;
        loadInfo();
      });
    };
    tick();
    const t = setInterval(tick, 15_000);
    return () => clearInterval(t);
  }, [active, pending, show, loadInfo]);

  useEffect(() => {
    if (!dep) return setQr("");
    QRCode.toDataURL(dep.address, { margin: 4, scale: 5, errorCorrectionLevel: "M", color: { dark: "#000000", light: "#ffffff" } })
      .then(setQr)
      .catch(() => setQr(""));
  }, [dep]);

  if (!info) return <p className="usdt-line">Checking…</p>;
  if (info.tokens.length === 0) return <p className="usdt-line">USDT is not available on this network yet.</p>;

  const picker = info.tokens.length > 1 && (
    <div className="seg usdt-tokens" role="group" aria-label="Coin">
      {info.tokens.map((t) => (
        <button
          key={t.ticker}
          className={`seg-btn ${t.ticker === info.ticker ? "active" : ""}`}
          onClick={() => {
            if (t.ticker === info.ticker) return;
            setToken(t.ticker);
            setInfo(null);
            setAmount("");
            setErr("");
          }}
        >
          {t.symbol}
        </button>
      ))}
    </div>
  );
  // The wallet offers this token, but it cannot be used right now (not live yet, or Ethereum unreachable).
  if (!info.available)
    return (
      <div className="usdt">
        {picker}
        <div className="msg warn usdt-warn">
          {info.symbol || "This coin"} cannot be used right now: {info.reason}
        </div>
      </div>
    );

  const D = info.decimals;
  const sym = info.symbol;
  const coin = info.ticker;
  const amt = (base: number) => fmtAsset(base, D);
  const deposits = dep ? dep.deposits.filter((x) => x.ticker === coin) : [];
  const mine = redeems.filter((r) => (r.ticker || info.tokens[0].ticker) === coin);
  const want = toBase(amount, D);
  const receive = Number.isFinite(want) ? Math.max(0, want - info.redeem_fee) : 0;
  const toOk = /^0x[0-9a-fA-F]{40}$/.test(to.trim());

  async function withdraw() {
    setErr("");
    if (!Number.isFinite(want) || want <= 0) return setErr("Enter an amount.");
    if (want < info!.min_amount) return setErr(`The smallest withdrawal is ${amt(info!.min_amount)} ${sym}.`);
    if (want > info!.balance) return setErr(`You have ${amt(info!.balance)} ${coin}.`);
    if (!toOk) return setErr("Enter an Ethereum address. It starts with 0x and has 40 more characters.");
    setBusy(true);
    try {
      const r = await usdtRedeem(amount.trim().replace(",", "."), to.trim(), coin);
      setRedeems((l) => [r, ...l.filter((x) => x.index !== r.index)]);
      setAmount("");
      setTo("");
      loadInfo();
    } catch (e) {
      setErr(String(e));
      usdtRedeems().then(setRedeems).catch(() => {});
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="usdt">
      {picker}
      <div className="usdt-balance">
        <span className="util">{coin} in this wallet</span>
        <div className="reward-amount" style={{ fontSize: "1.5rem" }}>{amt(info.balance)} {coin}</div>
      </div>

      <div className="seg" style={{ marginTop: "1rem" }}>
        <button className={`seg-btn ${tab === "deposit" ? "active" : ""}`} onClick={() => setTab("deposit")}>
          Deposit <span className="seg-sub">{sym} in</span>
        </button>
        <button className={`seg-btn ${tab === "withdraw" ? "active" : ""}`} onClick={() => setTab("withdraw")}>
          Withdraw <span className="seg-sub">{sym} out</span>
        </button>
      </div>

      {tab === "deposit" && (
        <div style={{ marginTop: "1.1rem" }}>
          {depErr && !dep && <div className="msg err">{depErr}</div>}
          {!dep && !depErr && <p className="usdt-line">Getting your deposit address…</p>}
          {dep && (
            <>
              <div className="buy-pay">
                {qr && (
                  <div className="qr-tile">
                    <img src={qr} alt={`Your ${sym} deposit address as a QR code`} />
                  </div>
                )}
                <div className="buy-pay-text">
                  <div className="buy-pay-amount">Send {sym} to this address</div>
                  <code className="buy-addr">{dep.address}</code>
                  <div className="addr-actions">
                    <button
                      className="btn-secondary"
                      onClick={() => {
                        void copy(dep.address);
                        setCopied(true);
                        setTimeout(() => setCopied(false), 1500);
                      }}
                    >
                      {copied ? "Copied" : "Copy address"}
                    </button>
                  </div>
                  <p className="usdt-line" style={{ marginTop: "0.8rem" }}>
                    This address is yours. Use it as often as you like. Each payment shows up here as {coin}{" "}
                    about 15 minutes after Ethereum confirms it.
                  </p>
                </div>
              </div>
              <div className="msg warn usdt-warn">
                Only send {sym} on Ethereum (ERC-20). {sym} on Tron or any other network will not arrive.
                {info.tokens.length > 1
                  ? ` This address also takes ${info.tokens.filter((t) => t.ticker !== coin).map((t) => t.symbol).join(", ")}. Any other coin will not arrive.`
                  : " Any other coin will not arrive."}
              </div>
              <div className="usdt-terms">
                <span>Smallest deposit: <b>{amt(info.min_amount)} {sym}</b></span>
                <span>Fee per deposit: <b>{amt(info.mint_fee)} {sym}</b></span>
              </div>
              {depErr && <div className="msg err">Could not refresh: {depErr}</div>}
              {deposits.length > 0 && (
                <div className="usdt-list">
                  <h3>Your {sym} deposits</h3>
                  {deposits.map((x) => (
                    <div key={`${x.tx}:${x.log_index}`} className="usdt-row">
                      <b>{amt(x.value)} {coin}</b>
                      {(() => {
                        const st = usdtDepositStage(x, coin);
                        return (
                          <span className={st.step === 3 ? "usdt-ok" : st.step === 0 ? "usdt-bad" : "usdt-wait"}>
                            {st.step > 0 && st.step < 3 && <span className="usdt-step">Step {st.step} of 3</span>}
                            {st.step === 3 ? "Arrived in this wallet" : st.step === 0 ? st.detail : `${st.title}. ${st.detail}`}
                          </span>
                        );
                      })()}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      )}

      {tab === "withdraw" && (
        <div style={{ marginTop: "1.1rem" }}>
          <div className="field">
            <label>Amount ({coin})</label>
            <input value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" placeholder="100" />
            <div className="usdt-hint">
              You have {amt(info.balance)} {coin}. Smallest withdrawal: {amt(info.min_amount)}.
            </div>
          </div>
          <div className="field">
            <label>Pay to (Ethereum address)</label>
            <input value={to} onChange={(e) => setTo(e.target.value)} placeholder="0x…" spellCheck={false} autoCapitalize="off" autoCorrect="off" />
            <div className="usdt-hint">Any Ethereum address works, an exchange deposit address too. It does not need ETH.</div>
          </div>
          <div className="buy-receive">
            {Number.isFinite(want) && want > 0 ? (
              <>
                The address gets <b>{amt(receive)} {sym}</b>
                <span className="usdt-fee"> after the {amt(info.redeem_fee)} {sym} fee</span>
              </>
            ) : (
              <span className="usdt-fee">The fee is {amt(info.redeem_fee)} {sym} per withdrawal.</span>
            )}
          </div>
          {err && <div className="msg err">{err}</div>}
          <button className="btn-primary btn-block" disabled={busy} onClick={withdraw}>
            {busy ? `Locking your ${coin}…` : "Withdraw"}
          </button>
          <p className="usdt-line" style={{ marginTop: "0.8rem" }}>
            It takes about 20 minutes. Keep the wallet open until it says Paid. If the bridge does not pay,
            your {coin} comes back to this wallet after a day. Check the address twice. A payment to a wrong
            address cannot be undone.
          </p>
        </div>
      )}

      {mine.length > 0 && tab === "withdraw" && (
        <div className="usdt-list">
          <h3>Your {sym} withdrawals</h3>
          {mine.map((r) => {
            const l = redeemLine(r);
            return (
              <div key={r.index} className="usdt-row">
                <b>{amt(r.amount)} {coin}</b>
                <span>to {short(r.to)}</span>
                <span className={l.tone === "ok" ? "usdt-ok" : l.tone === "bad" ? "usdt-bad" : "usdt-wait"}>{l.text}</span>
                {r.note && !r.done && <span className="usdt-note">{r.note}</span>}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
