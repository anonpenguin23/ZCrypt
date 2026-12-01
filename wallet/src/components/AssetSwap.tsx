import { useCallback, useEffect, useState } from "react";
import { call, fmtAsset, toBaseAsset, HeldAsset } from "../lib/api";
import { CopyButton } from "./Share";

interface Listed {
  asset_id: string;
  ticker: string;
  decimals: number;
}

interface Offer {
  ticket: string;
  give_ticker: string;
  take_ticker: string;
  my_timeout: number;
  locked: boolean;
}

interface Preview {
  receive_ticker: string;
  receive_amount: string;
  receive_decimals: number;
  pay_ticker: string;
  pay_amount: string;
  pay_decimals: number;
  their_timeout: number;
  blocks_left: number;
  my_timeout: number;
  pay_balance: string;
}

interface Pending {
  role: string;
  give_ticker: string;
  take_ticker: string;
  give_amount: string;
  take_amount: string;
  give_decimals: number;
  take_decimals: number;
  phase: string;
  ticket: string;
  my_escrow_hex: string;
  my_timeout: number;
  can_refund: boolean;
}

/** A swap one person asks another for: what the asker pays and receives, and the one-time
 *  address the other wallet makes its offer to. It travels as text the two people send
 *  each other however they like. */
interface Request {
  payAmount: string;
  payTicker: string;
  payId: string;
  receiveAmount: string;
  receiveTicker: string;
  receiveId: string;
  address: string;
}

const REQUEST_TAG = "zcrypt-swap-request/1";

function requestText(r: Request): string {
  return [
    `ZCrypt swap request: I pay ${r.payAmount} ${r.payTicker}, you pay ${r.receiveAmount} ${r.receiveTicker}.`,
    "Copy this whole message and paste it into Swap in your ZCrypt wallet.",
    "",
    REQUEST_TAG,
    `i-pay: ${r.payAmount} ${r.payTicker} #${r.payId}`,
    `i-receive: ${r.receiveAmount} ${r.receiveTicker} #${r.receiveId}`,
    `address: ${r.address}`,
  ].join("\n");
}

function parseRequest(text: string): Request | null {
  if (!text.includes(REQUEST_TAG)) return null;
  const leg = (name: string) => text.match(new RegExp(`${name}:\\s*([0-9]+(?:\\.[0-9]+)?)\\s+(\\S+)\\s+#([0-9]+)`));
  const pay = leg("i-pay");
  const receive = leg("i-receive");
  const address = text.match(/address:\s*(zc1[0-9a-z]+)/);
  if (!pay || !receive || !address) return null;
  return { payAmount: pay[1], payTicker: pay[2], payId: pay[3], receiveAmount: receive[1], receiveTicker: receive[2], receiveId: receive[3], address: address[1] };
}

/** "1 zUSDT = 2 ZCRYPT", or nothing while an amount is missing. */
function rate(payAmt: string, payTicker: string, takeAmt: string, takeTicker: string): string {
  const a = Number(payAmt);
  const b = Number(takeAmt);
  if (!(a > 0) || !(b > 0)) return "";
  const per = b / a;
  const shown = per >= 100 ? per.toFixed(2) : per >= 1 ? per.toFixed(4) : per.toPrecision(4);
  return `1 ${payTicker} = ${Number(shown)} ${takeTicker}`;
}

type View =
  | { kind: "home" }
  /** I asked for a swap: the request to send, then their offer to check. */
  | { kind: "share"; request: Request }
  /** Someone asked me for a swap. */
  | { kind: "asked"; request: Request }
  /** I locked my side for their request: the offer to send back. */
  | { kind: "offer"; request: Request; offer: Offer }
  /** An offer pasted on its own, with no request of mine before it. */
  | { kind: "review" };

/**
 * Swap one coin for another with a person who holds it. Nothing is asked of the user
 * before it is needed: first the two coins, then a message to send, then the reply.
 */
export default function AssetSwap({ active }: { active: boolean }) {
  const [view, setView] = useState<View>({ kind: "home" });
  const [held, setHeld] = useState<HeldAsset[]>([]);
  const [listed, setListed] = useState<Listed[]>([]);
  const [giveId, setGiveId] = useState("0");
  const [giveAmt, setGiveAmt] = useState("");
  const [takeId, setTakeId] = useState("");
  const [takeAmt, setTakeAmt] = useState("");
  const [pasted, setPasted] = useState("");
  const [offerText, setOfferText] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewOf, setPreviewOf] = useState("");
  const [pending, setPending] = useState<Pending[]>([]);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");

  const load = useCallback(async () => {
    const [h, listedAssets, open] = await Promise.all([
      call<HeldAsset[]>("held_assets"),
      call<Listed[]>("registered_assets"),
      call<Pending[]>("list_pending_swaps"),
    ]);
    const spendable = h.filter((a) => a.balance > 0);
    setHeld(spendable);
    setListed(listedAssets);
    setPending(open);
    setGiveId((cur) => (spendable.some((a) => a.asset_id === cur) ? cur : spendable[0]?.asset_id ?? "0"));
    setTakeId((cur) => (listedAssets.some((a) => a.asset_id === cur) ? cur : ""));
  }, []);

  useEffect(() => {
    if (!active) return;
    load().catch((e) => setErr(String(e)));
  }, [active, load]);

  // Finish a swap whose other side has locked, without asking the user to do it.
  useEffect(() => {
    if (!active) return;
    const t = setInterval(async () => {
      try {
        const notes = await call<string[]>("swap_asset_settle");
        if (notes.length) {
          setNote(notes[notes.length - 1]);
          setPending(await call<Pending[]>("list_pending_swaps"));
        }
      } catch {
        /* the next pass retries */
      }
    }, 8_000);
    return () => clearInterval(t);
  }, [active]);

  const give = held.find((a) => a.asset_id === giveId);
  const receiveChoices = listed.filter((a) => a.asset_id !== giveId);
  const take = receiveChoices.find((a) => a.asset_id === takeId) ?? receiveChoices[0];

  function home() {
    setView({ kind: "home" });
    setErr("");
    setOfferText("");
    setPreview(null);
    setPreviewOf("");
    setPasted("");
  }

  /** The coins are chosen: only now is a one-time swap address made, and the message built. */
  async function propose() {
    setErr("");
    setNote("");
    if (!give) return setErr("This wallet holds nothing to swap yet.");
    if (!take) return setErr("Choose the coin you want to receive.");
    try {
      if (toBaseAsset(giveAmt, give.decimals) <= 0 || toBaseAsset(takeAmt, take.decimals) <= 0) return setErr("Enter both amounts.");
      if (toBaseAsset(giveAmt, give.decimals) > give.balance) return setErr(`That is more ${give.ticker} than this wallet can spend.`);
    } catch (e) {
      return setErr(String(e instanceof Error ? e.message : e));
    }
    setBusy("propose");
    try {
      const address = await call<string>("swap_receive_address");
      setView({
        kind: "share",
        request: { payAmount: giveAmt.trim(), payTicker: give.ticker, payId: give.asset_id, receiveAmount: takeAmt.trim(), receiveTicker: take.ticker, receiveId: take.asset_id, address },
      });
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  /** Whatever the other person sent: a request to answer, or an offer to check. */
  async function openPasted() {
    setErr("");
    setNote("");
    const text = pasted.trim();
    if (!text) return setErr("Paste the message they sent you.");
    const request = parseRequest(text);
    if (request) return setView({ kind: "asked", request });
    if (text.includes(REQUEST_TAG)) return setErr("That swap request is incomplete. Ask them to copy the whole message again.");
    setOfferText(text);
    setView({ kind: "review" });
    await review(text);
  }

  /** Lock my side of the swap someone asked for, and get the offer to send back. */
  async function answer(request: Request) {
    setErr("");
    const mine = held.find((a) => a.asset_id === request.receiveId);
    const theirs = listed.find((a) => a.asset_id === request.payId);
    if (!mine) return setErr(`This wallet holds no ${request.receiveTicker} to pay with.`);
    if (!theirs) return setErr(`${request.payTicker} is not a coin this network lists.`);
    let giveBase: number;
    let takeBase: number;
    try {
      giveBase = toBaseAsset(request.receiveAmount, mine.decimals);
      takeBase = toBaseAsset(request.payAmount, theirs.decimals);
    } catch (e) {
      return setErr(String(e instanceof Error ? e.message : e));
    }
    if (giveBase > mine.balance) return setErr(`That is more ${mine.ticker} than this wallet can spend.`);
    setBusy("answer");
    try {
      const offer = await call<Offer>("swap_asset_start", {
        giveAsset: mine.asset_id,
        giveAmount: giveBase,
        takeAsset: theirs.asset_id,
        takeAmount: takeBase,
        makerAddress: request.address,
      });
      setView({ kind: "offer", request, offer });
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  // Decode and show the terms. Nothing is locked until the user confirms them.
  async function review(text: string) {
    setErr("");
    setPreview(null);
    if (!text.trim()) return setErr("Paste the offer they sent back.");
    setBusy("preview");
    try {
      const p = await call<Preview>("swap_asset_preview", { ticket: text.trim() });
      setPreview(p);
      setPreviewOf(text.trim());
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  // Lock exactly the reviewed offer.
  async function accept() {
    setErr("");
    if (!preview || previewOf !== offerText.trim()) return setErr("Check the offer first.");
    setBusy("accept");
    try {
      const msg = await call<string>("swap_asset_accept", { ticket: previewOf });
      home();
      setNote(msg);
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  async function refund(escrow: string) {
    setErr("");
    setBusy("refund");
    try {
      setNote(await call<string>("swap_asset_refund", { escrowHex: escrow }));
      await load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy("");
    }
  }

  const reviewed = preview && previewOf === offerText.trim() ? preview : null;
  // An offer that answers my own request has to say what I asked for.
  const asked = view.kind === "share" ? view.request : null;
  const differs =
    !!reviewed &&
    !!asked &&
    (reviewed.pay_ticker !== asked.payTicker ||
      reviewed.receive_ticker !== asked.receiveTicker ||
      fmtAsset(Number(reviewed.pay_amount), reviewed.pay_decimals) !== fmtAsset(toBaseAssetSafe(asked.payAmount, reviewed.pay_decimals), reviewed.pay_decimals) ||
      fmtAsset(Number(reviewed.receive_amount), reviewed.receive_decimals) !== fmtAsset(toBaseAssetSafe(asked.receiveAmount, reviewed.receive_decimals), reviewed.receive_decimals));

  const terms = (pay: string, receive: string) => (
    <div className="swap-terms">
      <div>
        <span>You pay</span>
        <b>{pay}</b>
      </div>
      <div className="swap-terms-arrow" aria-hidden="true">→</div>
      <div>
        <span>You receive</span>
        <b>{receive}</b>
      </div>
    </div>
  );

  const offerCheck = reviewed && (
    <div className={`swap-check${differs ? " bad" : ""}`}>
      <div className="swap-check-title">{differs ? "This is not the swap you asked for" : "Check before you confirm"}</div>
      {terms(
        `${fmtAsset(Number(reviewed.pay_amount), reviewed.pay_decimals)} ${reviewed.pay_ticker}`,
        `${fmtAsset(Number(reviewed.receive_amount), reviewed.receive_decimals)} ${reviewed.receive_ticker}`,
      )}
      {Number(reviewed.pay_amount) > Number(reviewed.pay_balance) && (
        <div className="msg err">This is more {reviewed.pay_ticker} than this wallet can spend.</div>
      )}
      <button className="btn-primary btn-block" disabled={busy !== ""} onClick={accept}>
        {busy === "accept" ? "Locking your side…" : `Confirm: pay ${fmtAsset(Number(reviewed.pay_amount), reviewed.pay_decimals)} ${reviewed.pay_ticker}`}
      </button>
      <div className="swap-fine">
        Both sides finish or both get their coins back. If it does not finish, yours return at block {reviewed.my_timeout.toLocaleString()}. Keep the wallet open until it settles.
      </div>
    </div>
  );

  return (
    <div className="swap">
      {view.kind === "home" && (
        <>
          <p className="swap-lead">Swap one coin for another with someone who holds it. Either both of you get what you agreed, or both get your coins back.</p>

          <div className="swap-box">
            <div className="swap-leg">
              <div className="swap-leg-head">
                <span>You pay</span>
                {give && <span>Available {fmtAsset(give.balance, give.decimals)} {give.ticker}</span>}
              </div>
              <div className="swap-leg-row">
                <input value={giveAmt} onChange={(e) => setGiveAmt(e.target.value)} placeholder="0" inputMode="decimal" aria-label="Amount you pay" />
                <select value={giveId} onChange={(e) => setGiveId(e.target.value)} aria-label="Coin you pay">
                  {held.map((a) => (
                    <option key={a.asset_id} value={a.asset_id}>{a.ticker}</option>
                  ))}
                </select>
              </div>
            </div>
            <div className="swap-mid" aria-hidden="true">↓</div>
            <div className="swap-leg">
              <div className="swap-leg-head">
                <span>You receive</span>
              </div>
              <div className="swap-leg-row">
                <input value={takeAmt} onChange={(e) => setTakeAmt(e.target.value)} placeholder="0" inputMode="decimal" aria-label="Amount you receive" />
                <select value={take?.asset_id ?? ""} onChange={(e) => setTakeId(e.target.value)} aria-label="Coin you receive">
                  {receiveChoices.map((a) => (
                    <option key={a.asset_id} value={a.asset_id}>{a.ticker}</option>
                  ))}
                </select>
              </div>
            </div>
          </div>
          {give && take && rate(giveAmt, give.ticker, takeAmt, take.ticker) && <div className="swap-rate">{rate(giveAmt, give.ticker, takeAmt, take.ticker)}</div>}
          <button className="btn-primary btn-block" disabled={busy !== ""} onClick={propose}>
            {busy === "propose" ? "Preparing…" : "Continue"}
          </button>

          <div className="swap-or"><span>or</span></div>

          <div className="swap-paste">
            <label htmlFor="swap-paste">Did someone send you a swap message? Paste it here.</label>
            <textarea id="swap-paste" value={pasted} onChange={(e) => setPasted(e.target.value)} rows={3} placeholder="A swap request, or an offer that starts with zcswap1" />
            <button className="btn-secondary btn-block" disabled={busy !== "" || !pasted.trim()} onClick={openPasted}>Open it</button>
          </div>
        </>
      )}

      {view.kind === "share" && (
        <>
          {terms(`${view.request.payAmount} ${view.request.payTicker}`, `${view.request.receiveAmount} ${view.request.receiveTicker}`)}
          <ol className="swap-steps">
            <li>
              <div className="swap-step-title">Send this message to the other person</div>
              <p>Any chat or email works. It holds the swap and a one-time address made for it. Nothing is locked yet.</p>
              <textarea readOnly value={requestText(view.request)} rows={4} onFocus={(e) => e.target.select()} />
              <CopyButton text={requestText(view.request)} label="Copy message" />
            </li>
            <li>
              <div className="swap-step-title">They paste it into Swap in their wallet</div>
              <p>Their wallet shows them the same swap, locks their {view.request.receiveTicker} and gives them an offer to send back to you.</p>
            </li>
            <li>
              <div className="swap-step-title">Paste the offer they send back</div>
              <textarea
                value={offerText}
                onChange={(e) => { setOfferText(e.target.value); setPreview(null); }}
                rows={3}
                placeholder="zcswap1…"
              />
              {!reviewed && (
                <button className="btn-primary btn-block" disabled={busy !== "" || !offerText.trim()} onClick={() => review(offerText)}>
                  {busy === "preview" ? "Reading the offer…" : "Check the offer"}
                </button>
              )}
              {offerCheck}
            </li>
          </ol>
          <button className="btn-link" disabled={busy !== ""} onClick={home}>Start over</button>
        </>
      )}

      {view.kind === "asked" && (
        <>
          <div className="swap-step-title">Someone is asking you for this swap</div>
          {terms(`${view.request.receiveAmount} ${view.request.receiveTicker}`, `${view.request.payAmount} ${view.request.payTicker}`)}
          {(() => {
            const mine = held.find((a) => a.asset_id === view.request.receiveId);
            return (
              <div className="swap-fine">
                {mine ? `You have ${fmtAsset(mine.balance, mine.decimals)} ${mine.ticker}.` : `This wallet holds no ${view.request.receiveTicker}.`} Only agree to amounts you
                have settled with them. Your coins are locked for this swap alone and come back if it does not finish.
              </div>
            );
          })()}
          <button className="btn-primary btn-block" disabled={busy !== ""} onClick={() => answer(view.request)}>
            {busy === "answer" ? "Locking your side…" : `Agree: lock ${view.request.receiveAmount} ${view.request.receiveTicker}`}
          </button>
          <button className="btn-link" disabled={busy !== ""} onClick={home}>Not now</button>
        </>
      )}

      {view.kind === "offer" && (
        <>
          {terms(`${view.request.receiveAmount} ${view.request.receiveTicker}`, `${view.request.payAmount} ${view.request.payTicker}`)}
          <ol className="swap-steps">
            <li>
              <div className="swap-step-title">Send this offer back to them</div>
              <p>
                {view.offer.locked
                  ? `Your ${view.offer.give_ticker} is locked for this swap. If they never confirm, it comes back at block ${view.offer.my_timeout.toLocaleString()}.`
                  : `Nothing is locked yet. They lock first, then this wallet locks your ${view.offer.give_ticker} on its own.`}
              </p>
              <textarea readOnly value={view.offer.ticket} rows={4} onFocus={(e) => e.target.select()} />
              <CopyButton text={view.offer.ticket} label="Copy offer" />
            </li>
            <li>
              <div className="swap-step-title">They confirm it in their wallet</div>
              <p>The swap then finishes on its own. Keep this wallet open until it does. You can follow it under In progress below.</p>
            </li>
          </ol>
          <button className="btn-secondary btn-block" disabled={busy !== ""} onClick={home}>Done</button>
        </>
      )}

      {view.kind === "review" && (
        <>
          <div className="swap-step-title">An offer for you</div>
          {busy === "preview" && <div className="swap-fine">Reading the offer…</div>}
          {offerCheck}
          <button className="btn-link" disabled={busy !== ""} onClick={home}>Back</button>
        </>
      )}

      {err && <div className="msg err">{err}</div>}
      {note && <div className="msg ok">{note}</div>}

      {pending.length > 0 && (
        <div className="swap-pending">
          <div className="swap-step-title">In progress</div>
          {pending.map((p) => (
            <div key={p.my_escrow_hex} className="swap-pending-row">
              {p.role === "taker"
                ? terms(`${fmtAsset(Number(p.give_amount), p.give_decimals)} ${p.give_ticker}`, `${fmtAsset(Number(p.take_amount), p.take_decimals)} ${p.take_ticker}`)
                : terms(`${fmtAsset(Number(p.take_amount), p.take_decimals)} ${p.take_ticker}`, `${fmtAsset(Number(p.give_amount), p.give_decimals)} ${p.give_ticker}`)}
              <div className="swap-fine">{p.phase}</div>
              <div className="swap-pending-actions">
                {p.ticket && <CopyButton text={p.ticket} label="Copy offer" />}
                <button className="btn-link" disabled={busy !== "" || !p.can_refund} onClick={() => refund(p.my_escrow_hex)}>
                  {p.can_refund ? "Take my coins back" : `Coins return at block ${p.my_timeout.toLocaleString()}`}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** An amount in base units, or -1 when the text is not an amount (so a comparison fails). */
function toBaseAssetSafe(amount: string, decimals: number): number {
  try {
    return toBaseAsset(amount, decimals);
  } catch {
    return -1;
  }
}
