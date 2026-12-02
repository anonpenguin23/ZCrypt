import { useEffect, useRef, useState } from "react";
import { call, copySensitive } from "../lib/api";
import ViewKeyCard from "./ViewKey";

interface ProverSelftest {
  prove_ms: number;
  verify_ms: number;
  proof_bytes: number;
  peak_rss_mb: number;
  threads: number;
}

interface NodeStatus {
  connected: boolean;
  height: number;
  app: string;
  version: string;
  /** Why the node is unusable (URL policy), or empty. */
  error: string;
}

// Full settings object — kept intact so saving one field never resets the others.
interface WalletSettings {
  node_url: string;
  btc_url: string;
  btc_user: string;
  btc_pass: string;
  btc_wallet: string;
  btc_network: string;
  btc_selfcustody: boolean;
  esplora_url: string;
  /** Ethereum servers of the owner's choosing. Empty or missing means the built-in ones. */
  eth_rpcs?: string[];
  tor_enabled: boolean;
  tor_proxy: string;
  broadcast_jitter: boolean;
  sale_url: string;
  /** Minutes without input before the wallet locks itself. 0 = never. */
  auto_lock_minutes: number;
  /** Make the first claim on a new reward key as soon as it reaches 1 ZCRYPT. */
  auto_first_claim: boolean;
}

const AUTO_LOCK_CHOICES = [0, 1, 5, 10, 30, 60];

export default function Settings() {
  const [testing, setTesting] = useState(false);
  const [selftestRes, setSelftestRes] = useState<ProverSelftest | null>(null);
  const [selftestErr, setSelftestErr] = useState("");
  async function selftest() {
    setTesting(true);
    setSelftestErr("");
    try {
      setSelftestRes(await call<ProverSelftest>("prover_selftest"));
    } catch (e) {
      setSelftestErr(String(e));
    } finally {
      setTesting(false);
    }
  }
  const [pw, setPw] = useState("");
  const [phrase, setPhrase] = useState("");
  const [err, setErr] = useState("");

  // H6 defense-in-depth: keep the recovery phrase in the DOM/JS heap only briefly.
  // A revealed seed auto-hides after 60s, and is always cleared when leaving Settings,
  // shrinking the window in which any injected script could read it.
  useEffect(() => {
    if (!phrase) return;
    const t = setTimeout(() => setPhrase(""), 60_000);
    return () => clearTimeout(t);
  }, [phrase]);
  useEffect(() => () => setPhrase(""), []);

  const [nodeUrl, setNodeUrl] = useState("");
  const [torEnabled, setTorEnabled] = useState(false);
  const [torProxy, setTorProxy] = useState("127.0.0.1:9050");
  const [full, setFull] = useState<WalletSettings | null>(null);
  const [status, setStatus] = useState<NodeStatus | null>(null);
  const [checking, setChecking] = useState(false);
  const [saved, setSaved] = useState(false);
  type TorStatus = {
    enabled: boolean;
    reachable: boolean;
    node_routed: boolean;
    bridge_routed: boolean;
    proxy: string;
    detail: string;
  };
  const [tor, setTor] = useState<TorStatus | null>(null);
  const [jitter, setJitter] = useState(true);
  const [autoLock, setAutoLock] = useState(10);
  const [autoClaim, setAutoClaim] = useState(true);
  const [pinned, setPinned] = useState<string | null>(null);
  // Bitcoin (self-custody): which network, and which Esplora server answers for it.
  const [btcNetwork, setBtcNetwork] = useState("bitcoin");
  const [esploraUrl, setEsploraUrl] = useState("");
  // The foundation's sale desk the Buy tab talks to ("send Bitcoin, get ZCRYPT").
  const [saleUrl, setSaleUrl] = useState("");
  interface IndexJob {
    running: boolean;
    phase: string;
    at: number;
    total: number;
    percent: number;
    coins: number;
    detail: string;
  }
  const [indexJob, setIndexJob] = useState<IndexJob | null>(null);
  const [indexKick, setIndexKick] = useState(0);
  const indexWasRunning = useRef(false);
  // Bumped when a rebuild starts, so a poll that was already in flight cannot
  // paint "idle" over the bar the click just showed.
  const indexEpoch = useRef(0);
  // The rebuild thread keeps going if this screen is hidden. Polling is how a
  // return to Settings still shows the bar where it is.
  useEffect(() => {
    const epoch = indexEpoch.current;
    let cancel = false;
    let timer = 0;
    const pull = async () => {
      try {
        const job = await call<IndexJob>("index_job");
        if (cancel || epoch !== indexEpoch.current) return;
        setIndexJob(job);
        if (job.running) timer = window.setTimeout(pull, 400);
      } catch {
        if (!cancel && epoch === indexEpoch.current) timer = window.setTimeout(pull, 1000);
      }
    };
    void pull();
    return () => {
      cancel = true;
      window.clearTimeout(timer);
    };
  }, [indexKick]);
  useEffect(() => {
    if (indexJob?.running) {
      indexWasRunning.current = true;
      return;
    }
    if (indexWasRunning.current && indexJob?.phase === "done") {
      indexWasRunning.current = false;
      window.dispatchEvent(new Event("zc-refresh"));
    }
    if (indexWasRunning.current && indexJob?.phase === "error") {
      indexWasRunning.current = false;
    }
  }, [indexJob]);
  async function rescan() {
    if (indexJob?.running) return;
    indexEpoch.current += 1;
    // Gray the button and show the bar before the command returns. The job itself
    // lives in the backend, so leaving this tab does not stop the rebuild.
    setIndexJob({
      running: true,
      phase: "fetching",
      at: 0,
      total: 0,
      percent: 0,
      coins: 0,
      detail: "Reading the chain from genesis.",
    });
    try {
      setIndexJob(await call<IndexJob>("rescan_from_genesis"));
      setIndexKick((k) => k + 1);
    } catch (e) {
      setIndexJob({
        running: false,
        phase: "error",
        at: 0,
        total: 0,
        percent: 0,
        coins: 0,
        detail: `Rebuild failed: ${String((e as Error)?.message ?? e)}`,
      });
    }
  }
  const [btcSaved, setBtcSaved] = useState(false);
  // Ethereum (token bridge): the servers the wallet asks, one per line; empty uses the built-in ones.
  const [ethRpcs, setEthRpcs] = useState("");
  const [ethInUse, setEthInUse] = useState<string[]>([]);
  const [ethSaved, setEthSaved] = useState(false);
  const [ethErr, setEthErr] = useState("");
  // The built-in servers, when the owner has given none: the box shows them so they can be
  // seen, reordered or replaced. Saved unchanged, they stay "built in" and follow later releases.
  const [ethBuiltIn, setEthBuiltIn] = useState<string[]>([]);
  const loadEthInUse = () =>
    call<[string[], boolean]>("eth_rpcs_in_use")
      .then((r) => {
        setEthInUse(r[0]);
        if (!r[1]) {
          setEthBuiltIn(r[0]);
          setEthRpcs((cur) => (cur.trim() ? cur : r[0].join("\n")));
        }
      })
      .catch(() => setEthInUse([]));
  useEffect(() => {
    void loadEthInUse();
  }, []);
  async function saveEthereum() {
    setEthErr("");
    if (!full) return;
    const typed = ethRpcs.split(/[\s,]+/).map((u) => u.trim()).filter(Boolean);
    const list = typed.join("\n") === ethBuiltIn.join("\n") ? [] : typed;
    const merged: WalletSettings = { ...full, eth_rpcs: list };
    try {
      await call("save_settings", { settings: merged });
    } catch (e) {
      setEthErr(String(e));
      return;
    }
    setFull(merged);
    setEthSaved(true);
    setTimeout(() => setEthSaved(false), 1500);
    void loadEthInUse();
  }
  const [btcErr, setBtcErr] = useState("");

  useEffect(() => {
    call<WalletSettings>("get_settings")
      .then((s) => {
        setFull(s);
        setNodeUrl(s.node_url);
        setTorEnabled(!!s.tor_enabled);
        setTorProxy(s.tor_proxy || "127.0.0.1:9050");
        setJitter(s.broadcast_jitter !== false);
        setAutoLock(s.auto_lock_minutes ?? 10);
        setAutoClaim(s.auto_first_claim !== false);
        setBtcNetwork(s.btc_network || "bitcoin");
        setEsploraUrl(s.esplora_url || "");
        if ((s.eth_rpcs ?? []).length > 0) setEthRpcs((s.eth_rpcs ?? []).join("\n"));
        setSaleUrl(s.sale_url || "");
      })
      .catch(() => {});
    checkNode();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Save the FULL settings object (preserving BTC + any other fields) with the
  // current node/Tor values applied.
  async function saveSettings(next: Partial<WalletSettings>) {
    const merged: WalletSettings = {
      node_url: nodeUrl.trim(),
      btc_url: full?.btc_url ?? "http://localhost:18443",
      btc_user: full?.btc_user ?? "zcrypt",
      btc_pass: full?.btc_pass ?? "zcrypt",
      btc_wallet: full?.btc_wallet ?? "demo",
      btc_network: full?.btc_network ?? "bitcoin",
      btc_selfcustody: full?.btc_selfcustody ?? true,
      esplora_url: full?.esplora_url ?? "https://blockstream.info/api",
      eth_rpcs: full?.eth_rpcs ?? [],
      tor_enabled: torEnabled,
      tor_proxy: torProxy.trim() || "127.0.0.1:9050",
      broadcast_jitter: jitter,
      sale_url: full?.sale_url ?? "https://buy.zcrypt.network",
      auto_lock_minutes: autoLock,
      auto_first_claim: autoClaim,
      ...next,
    };
    setErr("");
    try {
      await call("save_settings", { settings: merged });
    } catch (e) {
      setErr(String(e));
      return;
    }
    setFull(merged);
    setSaved(true);
    setTimeout(() => setSaved(false), 1500);
    checkNode();
  }

  async function saveNode() {
    await saveSettings({ node_url: nodeUrl.trim() });
  }

  async function saveBitcoin() {
    setBtcErr("");
    const merged: WalletSettings = {
      ...(full ?? {
        node_url: nodeUrl.trim(),
        btc_url: "http://localhost:18443",
        btc_user: "zcrypt",
        btc_pass: "zcrypt",
        btc_wallet: "demo",
        btc_network: "bitcoin",
        btc_selfcustody: true,
        esplora_url: "https://blockstream.info/api",
        tor_enabled: torEnabled,
        tor_proxy: torProxy.trim() || "127.0.0.1:9050",
        broadcast_jitter: jitter,
        sale_url: "https://buy.zcrypt.network",
        auto_lock_minutes: autoLock,
        auto_first_claim: autoClaim,
      }),
      btc_network: btcNetwork,
      esplora_url: esploraUrl.trim(),
    };
    try {
      await call("save_settings", { settings: merged });
    } catch (e) {
      setBtcErr(String(e));
      return;
    }
    setFull(merged);
    setBtcSaved(true);
    setTimeout(() => setBtcSaved(false), 1500);
  }

  async function checkNode() {
    setChecking(true);
    try {
      const s = await call<NodeStatus>("node_status");
      setStatus(s);
    } catch {
      setStatus({ connected: false, height: 0, app: "", version: "", error: "" });
    } finally {
      setChecking(false);
    }
    try {
      setTor(await call<TorStatus>("tor_status"));
    } catch {
      setTor(null);
    }
    try {
      setPinned(await call<string | null>("chain_pin"));
    } catch {
      setPinned(null);
    }
  }

  async function reveal() {
    setErr("");
    setPhrase("");
    try {
      const p = await call<string>("get_seed_phrase", { password: pw });
      setPhrase(p);
      setPw("");
    } catch (e) {
      setErr("Wrong password.");
    }
  }

  return (
    <div>
      <h2 className="view-title">Settings</h2>

      <div className="card">
        <h2>Consensus Node</h2>
        <div className="field" style={{ marginTop: "0.8rem" }}>
          <label>CometBFT RPC URL</label>
          <input value={nodeUrl} onChange={(e) => setNodeUrl(e.target.value)} placeholder="https://rpc.zcrypt.network" />
          <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
            The public node <code>https://rpc.zcrypt.network</code> is the default and works out of the box. A remote node
            must be <code>https://</code> or a Tor <code>.onion</code> address; plain <code>http://</code> is accepted only
            for a node on this machine (<code>http://localhost:36657</code> for a local devnet), because unencrypted RPC lets
            anyone on the path read and alter your queries and transactions.
          </div>
        </div>
        <div style={{ display: "flex", gap: "0.6rem", alignItems: "center", flexWrap: "wrap" }}>
          <button className="btn-primary" onClick={saveNode}>{saved ? "✓ Saved" : "Save"}</button>
          <button className="btn-secondary" onClick={checkNode}>{checking ? "Checking…" : "Test Connection"}</button>
          <div style={{ marginLeft: "auto" }}>
            {status ? (
              status.connected ? (
                <span style={{ color: "var(--color-green)" }}>
                  ● Connected · {status.app} v{status.version} · height {status.height}
                </span>
              ) : status.error ? (
                <span style={{ color: "var(--color-red)" }}>● Refused: {status.error}</span>
              ) : (
                <span style={{ color: "var(--color-red)" }}>● Not reachable — is your node running?</span>
              )
            ) : (
              <span style={{ opacity: 0.5 }}>…</span>
            )}
          </div>
        </div>
        {err && <div className="msg err">{err}</div>}
        <div style={{ fontSize: "0.8rem", marginTop: "0.6rem" }}>
          {pinned ? (
            <>
              Signatures pinned to chain <code style={{ color: "var(--color-cyan)" }}>{pinned}</code>. The wallet
              refuses to sign for a node reporting any other chain id.
            </>
          ) : (
            <>No chain pinned yet: the first node you connect to defines the chain your signatures bind to.</>
          )}
        </div>
        <div style={{ fontSize: "0.78rem", opacity: 0.6, marginTop: "0.9rem" }}>
          The node operator sees your IP and which blocks you fetch, not your keys, amounts or addresses. Turn on Tor below
          to hide the IP as well. A local devnet with empty blocks disabled holds a stable height while idle; that is not a
          stall.
        </div>
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>₿ Bitcoin</h2>
        <div style={{ fontSize: "0.82rem", opacity: 0.75, marginBottom: "0.7rem" }}>
          Your Bitcoin keys come from the same recovery phrase (BIP-84). Balances, fee estimates and broadcasts go through
          an <b>Esplora</b> server, which therefore learns your Bitcoin addresses. Use your own, or route it over Tor.
        </div>
        <div className="field">
          <label>Network</label>
          <select value={btcNetwork} onChange={(e) => setBtcNetwork(e.target.value)}>
            <option value="bitcoin">Bitcoin mainnet</option>
            <option value="signet">Signet (test coins)</option>
            <option value="testnet4">Testnet4 (test coins)</option>
            <option value="regtest">Regtest (local bitcoind)</option>
          </select>
        </div>
        <div className="field">
          <label>Sale desk URL (Buy tab)</label>
          <input
            value={saleUrl}
            onChange={(e) => setSaleUrl(e.target.value)}
            onBlur={() => saveSettings({ sale_url: saleUrl.trim() })}
            placeholder="https://buy.zcrypt.network"
          />
          <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
            Where the Buy tab gets its price and payment address. The foundation runs <code>https://buy.zcrypt.network</code>;
            a desk of your own is <code>zcrypt_sale</code> from the repo. Remote desks must be <code>https://</code> or <code>.onion</code>.
          </div>
        </div>
        <div className="field">
          <label>Esplora URL</label>
          <input value={esploraUrl} onChange={(e) => setEsploraUrl(e.target.value)} placeholder="https://blockstream.info/api" />
          <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
            Must match the network: mainnet <code>https://blockstream.info/api</code> or <code>https://mempool.space/api</code>;
            signet <code>https://mempool.space/signet/api</code>; testnet4 <code>https://mempool.space/testnet4/api</code>.
            Remote servers must be <code>https://</code> or <code>.onion</code>. Regtest ignores this and uses the local
            bitcoind wallet.
          </div>
        </div>
        <div style={{ display: "flex", gap: "0.6rem", alignItems: "center", flexWrap: "wrap" }}>
          <button className="btn-primary" onClick={saveBitcoin}>{btcSaved ? "✓ Saved" : "Save Bitcoin settings"}</button>
          <span style={{ fontSize: "0.78rem", opacity: 0.6 }}>Check the balance from the Portfolio tab; it is never fetched on its own.</span>
        </div>
        {btcErr && <div className="msg err">{btcErr}</div>}
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>Ethereum</h2>
        <div style={{ fontSize: "0.82rem", opacity: 0.75, marginBottom: "0.7rem" }}>
          USDT and other tokens come in and go out through Ethereum. The wallet asks Ethereum servers about the bridge and
          about your deposit address, and believes an answer only when <b>two servers give the same one</b>. A server that
          is busy or refusing is skipped and the next one is asked.
        </div>
        <div className="field">
          <label>Ethereum servers, one per line</label>
          <textarea
            rows={4}
            value={ethRpcs}
            onChange={(e) => setEthRpcs(e.target.value)}
            placeholder={"Empty uses the built-in servers"}
            spellCheck={false}
            style={{ width: "100%", fontFamily: "var(--zc-font-mono)", fontSize: "0.8rem" }}
          />
          <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
            These are free public servers from different providers, asked in this order. Change the list to use your own:
            give at least two, from different providers, each <code>https://</code> or <code>.onion</code>. A key from a
            provider such as Infura or Alchemy works and is not refused the way free servers are. Empty the box and save
            to go back to the built-in list.
            {ethInUse.length > 0 && (
              <>
                {" "}In use now, in this order: {ethInUse.map((u) => u.replace(/^https?:\/\//, "").split("/")[0]).join(", ")}.
              </>
            )}
          </div>
        </div>
        <div style={{ display: "flex", gap: "0.6rem", alignItems: "center", flexWrap: "wrap" }}>
          <button className="btn-primary" onClick={saveEthereum}>{ethSaved ? "✓ Saved" : "Save Ethereum settings"}</button>
        </div>
        {ethErr && <div className="msg err">{ethErr}</div>}
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>Tor Privacy</h2>
        <div style={{ fontSize: "0.82rem", opacity: 0.75, marginBottom: "0.7rem" }}>
          When enabled, the wallet reaches the node and the Esplora server <b>only through a local Tor proxy</b>, so the
          operators and anyone on the network path can't tie your IP to the coins you look up. <b>Off by default</b> so
          the wallet works out of the box; once on it is fail-closed. Queries, broadcasts and bridge traffic each use
          their own Tor circuit. Requires a Tor daemon running locally (hostnames, including <code>.onion</code>, resolve
          inside Tor, so there are no DNS leaks).
        </div>
        <label style={{ display: "flex", alignItems: "center", gap: "0.6rem", cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={torEnabled}
            onChange={(e) => {
              setTorEnabled(e.target.checked);
              saveSettings({ tor_enabled: e.target.checked });
            }}
            style={{ width: "auto" }}
          />
          <span>Route node + bridge traffic through Tor</span>
          {torEnabled && tor && (
            <span
              style={{
                fontSize: "0.8rem",
                color: !tor.reachable
                  ? "var(--color-red, #e5484d)"
                  : tor.node_routed
                    ? "var(--color-green)"
                    : "var(--color-amber, #d99a00)",
              }}
            >
              {!tor.reachable
                ? "● proxy unreachable"
                : tor.node_routed
                  ? "● routed via Tor"
                  : "● active (node is local → direct)"}
            </span>
          )}
        </label>
        <div className="field" style={{ marginTop: "0.8rem" }}>
          <label>Tor SOCKS proxy</label>
          <input
            value={torProxy}
            onChange={(e) => setTorProxy(e.target.value)}
            placeholder="127.0.0.1:9050"
          />
          <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
            Tor daemon default is <code>127.0.0.1:9050</code>; Tor Browser uses <code>127.0.0.1:9150</code>.
          </div>
        </div>
        <label style={{ display: "flex", alignItems: "center", gap: "0.6rem", cursor: "pointer", marginTop: "0.8rem" }}>
          <input
            type="checkbox"
            checked={jitter}
            onChange={(e) => {
              setJitter(e.target.checked);
              saveSettings({ broadcast_jitter: e.target.checked });
            }}
            style={{ width: "auto" }}
          />
          <span>Random delay before broadcasting (0.25 to 2.5 s), so submit time does not reveal proving time</span>
        </label>
        <button className="btn-primary" style={{ marginTop: "0.8rem" }} onClick={() => saveSettings({ tor_proxy: torProxy.trim() })}>
          {saved ? "✓ Saved" : "Save Tor settings"}
        </button>
        {torEnabled && tor && (
          <div className={tor.reachable ? "warn" : "msg err"} style={{ marginTop: "0.9rem" }}>
            {tor.detail} The wallet <b>fails closed</b> — it never falls back to a direct
            connection that would reveal your IP.
          </div>
        )}
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>Session</h2>
        <div className="field" style={{ marginTop: "0.8rem" }}>
          <label>Lock automatically</label>
          <select
            value={autoLock}
            onChange={(e) => {
              const m = Number(e.target.value);
              setAutoLock(m);
              saveSettings({ auto_lock_minutes: m });
            }}
          >
            {(AUTO_LOCK_CHOICES.includes(autoLock) ? AUTO_LOCK_CHOICES : [...AUTO_LOCK_CHOICES, autoLock]).map((m) => (
              <option key={m} value={m}>
                {m === 0 ? "Never" : `After ${m} minute${m === 1 ? "" : "s"} without input`}
              </option>
            ))}
          </select>
          <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
            The wallet also locks when the computer wakes from a sleep longer than this. A send in progress finishes
            first, and pending swaps, deposits and redeems keep settling while locked.
          </div>
        </div>
        <label style={{ display: "flex", alignItems: "center", gap: "0.6rem", cursor: "pointer", marginTop: "0.8rem" }}>
          <input
            type="checkbox"
            checked={autoClaim}
            onChange={(e) => {
              setAutoClaim(e.target.checked);
              saveSettings({ auto_first_claim: e.target.checked });
            }}
            style={{ width: "auto" }}
          />
          <span>Claim a new reward key's first rewards automatically, as soon as they reach 1 ZCRYPT</span>
        </label>
        <div style={{ fontSize: "0.76rem", opacity: 0.6, marginTop: "0.3rem" }}>
          The first claim on a reward key is safest when it is small and early. With this on, each sync asks the node
          about reward keys that have never been claimed (the query carries the reward key, not your payment address).
        </div>
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>Wallet Index</h2>
        <div style={{ fontSize: "0.82rem", opacity: 0.75, marginBottom: "0.7rem" }}>
          Rebuilds this wallet's local index of coins from the chain itself, starting at genesis. Handy after restoring
          on a new device or if the balance shown here ever disagrees with the chain.
        </div>
        <div style={{ display: "flex", gap: "0.6rem", alignItems: "center", flexWrap: "wrap" }}>
          <button className="btn-secondary" disabled={!!indexJob?.running} onClick={rescan}>
            {indexJob?.running ? "Rebuilding…" : "Rebuild index from genesis"}
          </button>
        </div>
        {indexJob && indexJob.phase !== "idle" && (
          <div style={{ marginTop: "0.85rem" }}>
            <div
              className="progress-bar"
              role="progressbar"
              aria-valuenow={indexJob.percent}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuetext={indexJob.detail}
              aria-label="Index rebuild progress"
            >
              <div
                className={indexJob.running && indexJob.percent === 0 ? "progress-fill waiting" : "progress-fill"}
                style={indexJob.running && indexJob.percent === 0 ? undefined : { width: `${indexJob.percent}%` }}
              />
            </div>
            <div style={{ fontSize: "0.82rem" }}>{indexJob.detail}</div>
          </div>
        )}
      </div>

      <ViewKeyCard />

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>Recovery Seed Phrase</h2>
        <p className="warn">Revealing your phrase exposes full control of your funds. Make sure no one is watching.</p>
        {!phrase ? (
          <div style={{ display: "flex", gap: "0.6rem", alignItems: "flex-end" }}>
            <div style={{ flex: 1 }}>
              <label>Password</label>
              <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && reveal()} />
            </div>
            <button className="btn-secondary" onClick={reveal}>Reveal</button>
          </div>
        ) : (
          <>
            <div className="mono-box" style={{ color: "var(--color-green)" }}>{phrase}</div>
            <button className="copy-btn" style={{ marginTop: "0.6rem" }} onClick={() => copySensitive(phrase)}>Copy (clipboard clears in 60 s)</button>
            <button className="btn-link" style={{ marginLeft: "0.8rem" }} onClick={() => setPhrase("")}>Hide</button>
          </>
        )}
        {err && <div className="msg err">{err}</div>}
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>Prover self-test</h2>
        <div style={{ fontSize: "0.8rem", opacity: 0.7, marginBottom: "0.6rem" }}>
          Every payment is a proof built on this device. This builds and checks one full-size
          transfer proof without touching your wallet or the network, so you know how long a
          payment takes here.
        </div>
        <button className="btn-secondary" disabled={testing} onClick={selftest}>
          {testing ? "Proving…" : "Run self-test"}
        </button>
        {selftestErr && <div className="msg err" style={{ marginTop: "0.6rem" }}>{selftestErr}</div>}
        {selftestRes && (
          <>
            <div className="card-row" style={{ marginTop: "0.6rem" }}>
              <span>Prove</span>
              <span style={{ color: "var(--color-cyan)" }}>{(selftestRes.prove_ms / 1000).toFixed(1)} s</span>
            </div>
            <div className="card-row">
              <span>Verify</span>
              <span style={{ color: "var(--color-cyan)" }}>{selftestRes.verify_ms} ms</span>
            </div>
            <div className="card-row">
              <span>Proof size</span>
              <span style={{ color: "var(--color-cyan)" }}>{(selftestRes.proof_bytes / 1024).toFixed(0)} KB</span>
            </div>
            <div className="card-row">
              <span>Peak memory</span>
              <span style={{ color: "var(--color-cyan)" }}>{selftestRes.peak_rss_mb} MB · {selftestRes.threads} cores</span>
            </div>
          </>
        )}
      </div>

      <div className="card" style={{ marginTop: "1.2rem" }}>
        <h2>ℹ️ About</h2>
        <div className="card-row" style={{ borderTop: "none", paddingTop: 0 }}>
          <span>Value proof</span>
          <span style={{ color: "var(--color-cyan)" }}>Plonky3 STARK · 244-bit conjectured · no trusted setup</span>
        </div>
        <div className="card-row">
          <span>Signatures & notes</span>
          <span style={{ color: "var(--color-cyan)" }}>ML-KEM-768 · post-quantum</span>
        </div>
        <div className="card-row">
          <span>Anonymity set</span>
          <span style={{ color: "var(--color-cyan)" }}>whole pool — every coin in history</span>
        </div>
        <div className="card-row">
          <span>Recovery</span>
          <span style={{ color: "var(--color-cyan)" }}>BIP-39 phrase · each shielded address has its own key to back up</span>
        </div>
      </div>
    </div>
  );
}
