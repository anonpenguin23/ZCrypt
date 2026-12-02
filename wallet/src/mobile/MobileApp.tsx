import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { appVisibility, call, clearSensitiveClipboard, LOCKED_EVENT } from "../lib/api";
import { authError, Icon, IconName, lockMessage, PinPad, Sheet } from "./ui";
import Fog from "../components/Fog";
import Onboarding from "./Onboarding";
import Lock from "./Lock";
import Home from "./Home";
import SendScreen from "./SendScreen";
import ReceiveScreen from "./ReceiveScreen";
import HistoryScreen from "./HistoryScreen";

export interface AuthStatus {
  wallet: boolean;
  /** The files came from another phone: the PIN cannot open them here, only the phrase. */
  copied?: boolean;
  pin: boolean;
  biometric: boolean;
  biometry_available: boolean;
  biometry_type: "faceid" | "touchid" | "none";
  locked_for_s: number;
}

/** What the phone calls its biometric: Apple's names on iOS, the generic ones on Android. */
export const bioName = (s: AuthStatus | null) =>
  /Android/.test(navigator.userAgent)
    ? s?.biometry_type === "faceid"
      ? "Face unlock"
      : "Fingerprint"
    : s?.biometry_type === "touchid"
      ? "Touch ID"
      : "Face ID";

interface AuthApi {
  status: AuthStatus;
  refreshStatus: () => Promise<AuthStatus>;
  /** Owner check before money leaves: biometrics first, the PIN sheet as fallback. */
  confirm: (title?: string) => Promise<boolean>;
  /** Ask for the PIN only (needed to switch biometrics on or change the PIN). */
  askPin: (title: string, verify: (pin: string) => Promise<void>) => Promise<boolean>;
  lock: () => Promise<void>;
  toast: (title: string, body?: string) => void;
}

const EMPTY: AuthStatus = { wallet: false, pin: false, biometric: false, biometry_available: false, biometry_type: "none", locked_for_s: 0 };
const AuthContext = createContext<AuthApi>({
  status: EMPTY,
  refreshStatus: async () => EMPTY,
  confirm: async () => false,
  askPin: async () => false,
  lock: async () => {},
  toast: () => {},
});
export const useAuth = () => useContext(AuthContext);

type Phase = "loading" | "onboard" | "adopt" | "lock" | "ready";
type Tab = "home" | "send" | "receive" | "history";
const TABS: { id: Tab; label: string; icon: IconName }[] = [
  { id: "home", label: "Portfolio", icon: "home" },
  { id: "send", label: "Send", icon: "send" },
  { id: "receive", label: "Receive", icon: "receive" },
  { id: "history", label: "History", icon: "history" },
];

interface PinRequest {
  title: string;
  verify: (pin: string) => Promise<void>;
  resolve: (ok: boolean) => void;
}

export default function MobileApp() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [status, setStatus] = useState<AuthStatus>(EMPTY);
  // `?tab=send` opens the browser preview on that tab (development builds only).
  const [tab, setTab] = useState<Tab>(() => {
    const asked = import.meta.env.DEV ? new URLSearchParams(window.location.search).get("tab") : null;
    return asked === "send" || asked === "receive" || asked === "history" ? asked : "home";
  });
  const [toasts, setToasts] = useState<{ id: number; title: string; body?: string }[]>([]);
  const [incoming, setIncoming] = useState<string[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);
  // The PIN sheet: one request at a time, resolved by the pad or by dismissing it.
  const [pinReq, setPinReq] = useState<PinRequest | null>(null);
  const [pinErr, setPinErr] = useState("");
  const [pinBusy, setPinBusy] = useState(false);
  const pinKey = useRef(0);

  const toast = useCallback((title: string, body?: string) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, title, body }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4500);
  }, []);

  const refreshStatus = useCallback(async () => {
    const s = await call<AuthStatus>("mobile_auth_status");
    setStatus(s);
    return s;
  }, []);

  // Boot: which gate applies?
  useEffect(() => {
    refreshStatus()
      .then((s) => setPhase(!s.wallet ? "onboard" : !s.pin ? "adopt" : "lock"))
      .catch((e) => {
        toast("Could not start", String(e));
        setPhase("onboard");
      });
  }, [refreshStatus, toast]);

  // Size the shell to what is actually visible. When the on-screen keyboard appears, iOS
  // shrinks the visual viewport and may scroll the web view; a shell sized to 100% of the
  // layout viewport then has its bottom (sheets, Done buttons, the tab bar) off screen,
  // and the shift can outlive the keyboard. Following visualViewport keeps every bottom
  // edge on screen on every iPhone size.
  useEffect(() => {
    const vv = window.visualViewport;
    const root = document.documentElement;
    if (!vv) return;
    const apply = () => {
      root.style.setProperty("--vvh", `${Math.round(vv.height)}px`);
      root.style.setProperty("--vvt", `${Math.round(vv.offsetTop)}px`);
      const tag = document.activeElement?.tagName;
      if (tag !== "INPUT" && tag !== "TEXTAREA" && (window.scrollY || vv.offsetTop)) window.scrollTo(0, 0);
    };
    // iOS: WebKit can keep a layout viewport shorter than the screen from before the web
    // view reached its final size (a band of native background below the page, the tab
    // bar pushed up). Ask the native side to re-run layout, and keep asking until the
    // viewport fills the screen: too early and the view has not settled yet.
    let fixTimer = 0;
    let fixTries = 0;
    const fixHeight = () => {
      window.clearTimeout(fixTimer);
      const tag = document.activeElement?.tagName;
      const typing = tag === "INPUT" || tag === "TEXTAREA";
      if (typing || window.screen.height - window.innerHeight <= 2 || fixTries >= 40) {
        fixTries = 0;
        return;
      }
      fixTries += 1;
      call("mobile_relayout")
        .catch(() => {})
        .then(() => {
          apply();
          fixTimer = window.setTimeout(fixHeight, fixTries < 6 ? 250 : 1000);
        });
    };
    const onResize = () => {
      apply();
      fixHeight();
    };
    apply();
    fixHeight();
    window.addEventListener("resize", onResize);
    document.addEventListener("visibilitychange", onResize);
    vv.addEventListener("resize", apply);
    vv.addEventListener("scroll", apply);
    window.addEventListener("focusout", () => setTimeout(apply, 50));
    return () => {
      window.clearTimeout(fixTimer);
      vv.removeEventListener("resize", apply);
      vv.removeEventListener("scroll", apply);
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", onResize);
    };
  }, []);

  // Files opened with the app (AirDrop, Files, Mail, and on Android any "Open with"):
  // credited under Receive once unlocked. Android hands a file over by relaunching or
  // resuming the activity, so the queue is drained again on every return to the foreground.
  useEffect(() => {
    // One file can arrive twice (the event and the folder both carry it): take it once.
    const seen = new Map<string, number>();
    const add = (files: string[]) => {
      const now = Date.now();
      const fresh = files.filter((f) => f && now - (seen.get(f) ?? 0) > 60_000);
      fresh.forEach((f) => seen.set(f, now));
      if (fresh.length) setIncoming((q) => [...q, ...fresh.filter((f) => !q.includes(f))]);
    };
    const drain = () => call<string[]>("take_opened_files").then(add).catch(() => {});
    drain();
    // A file that started the app can land a moment after the first drain.
    const late = [600, 2000].map((ms) => window.setTimeout(drain, ms));
    const onVisible = () => {
      if (document.visibilityState === "visible") drain();
    };
    document.addEventListener("visibilitychange", onVisible);
    let un: (() => void) | null = null;
    listen<string>("zcrypt-open", (e) => add([e.payload]))
      .then((u) => (un = u))
      .catch(() => {});
    return () => {
      late.forEach((t) => window.clearTimeout(t));
      document.removeEventListener("visibilitychange", onVisible);
      if (un) un();
    };
  }, []);
  useEffect(() => {
    if (phase === "ready" && incoming.length) setTab("receive");
  }, [phase, incoming.length]);

  const askPin = useCallback((title: string, verify: (pin: string) => Promise<void>) => {
    return new Promise<boolean>((resolve) => {
      pinKey.current += 1;
      setPinErr("");
      setPinReq({ title, verify, resolve });
    });
  }, []);

  async function pinEntered(pin: string) {
    if (!pinReq) return;
    setPinBusy(true);
    try {
      await pinReq.verify(pin);
      pinReq.resolve(true);
      setPinReq(null);
    } catch (e) {
      const a = authError(e);
      pinKey.current += 1;
      setPinErr(a.kind === "wrong" ? `Wrong PIN. ${a.n} attempt${a.n === 1 ? "" : "s"} left.` : a.kind === "locked" ? lockMessage(a.n) : a.msg);
    } finally {
      setPinBusy(false);
    }
  }
  function pinCancel() {
    pinReq?.resolve(false);
    setPinReq(null);
  }

  const confirm = useCallback(
    async (title = "Confirm this payment") => {
      if (status.biometric) {
        try {
          await call("mobile_confirm", { pin: null });
          return true;
        } catch (e) {
          if (authError(e).kind !== "biometric") {
            toast("Could not confirm", String(e));
            return false;
          }
          // Face ID declined or unavailable: fall through to the PIN.
        }
      }
      return askPin(title, (pin) => call("mobile_confirm", { pin }).then(() => undefined));
    },
    [status.biometric, askPin, toast]
  );

  const lock = useCallback(async () => {
    await clearSensitiveClipboard();
    await call("lock_wallet").catch(() => {});
    setTab("home");
    setPhase("lock");
  }, []);

  // Auto-lock. The backend keeps the clock: it is told when the app leaves the screen
  // and when it returns, and locks the wallet if it was away longer than the setting.
  // This shell only shows the lock screen when that has happened.
  useEffect(() => {
    if (phase !== "ready") return;
    const showLock = () => {
      void clearSensitiveClipboard();
      pinReq?.resolve(false);
      setPinReq(null);
      setTab("home");
      setPhase("lock");
    };
    const onVisibility = () => {
      appVisibility(document.visibilityState === "hidden")
        .then((locked) => locked && showLock())
        .catch(() => {});
    };
    document.addEventListener("visibilitychange", onVisibility);
    let un: (() => void) | null = null;
    let gone = false;
    listen(LOCKED_EVENT, showLock)
      .then((u) => (gone ? u() : (un = u)))
      .catch(() => {});
    return () => {
      gone = true;
      document.removeEventListener("visibilitychange", onVisibility);
      if (un) un();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);

  const api: AuthApi = { status, refreshStatus, confirm, askPin, lock, toast };

  function unlocked() {
    refreshStatus().catch(() => {});
    setRefreshTick((t) => t + 1);
    setPhase("ready");
  }

  return (
    <AuthContext.Provider value={api}>
      <div className="m-app">
        <Fog fps={15} />
        {phase === "loading" && <div className="m-gate" />}
        {(phase === "onboard" || phase === "adopt") && <Onboarding adopt={phase === "adopt"} onDone={unlocked} />}
        {phase === "lock" && <Lock onUnlocked={unlocked} onForgotten={() => refreshStatus().catch(() => {}).then(() => setPhase("onboard"))} />}

        {phase === "ready" && (
          <>
            <div className="m-screen" style={{ display: tab === "home" ? "block" : "none" }}>
              <Home refreshTick={refreshTick} onSend={() => setTab("send")} onReceive={() => setTab("receive")} />
            </div>
            <div className="m-screen" style={{ display: tab === "send" ? "block" : "none" }}>
              <SendScreen active={tab === "send"} onSent={() => setRefreshTick((t) => t + 1)} />
            </div>
            <div className="m-screen" style={{ display: tab === "receive" ? "block" : "none" }}>
              <ReceiveScreen
                active={tab === "receive"}
                incoming={incoming[0] ?? ""}
                onConsumed={() => setIncoming((q) => q.slice(1))}
                onReceived={() => setRefreshTick((t) => t + 1)}
              />
            </div>
            <div className="m-screen" style={{ display: tab === "history" ? "block" : "none" }}>
              <HistoryScreen active={tab === "history"} refreshTick={refreshTick} />
            </div>

            <nav className="m-tabs">
              {TABS.map((t) => (
                <button key={t.id} className={`m-tab ${tab === t.id ? "active" : ""}`} onClick={() => setTab(t.id)}>
                  <Icon name={t.icon} size={24} stroke={tab === t.id ? 2.1 : 1.8} />
                  {t.label}
                </button>
              ))}
            </nav>
          </>
        )}

        <Sheet open={pinReq !== null} onClose={pinCancel} title={pinReq?.title}>
          <PinPad onComplete={pinEntered} error={pinErr} resetKey={pinKey.current} disabled={pinBusy} message={pinBusy ? "Checking…" : "Enter your 6-digit PIN"} />
          <button className="m-btn ghost full" style={{ marginTop: 10 }} onClick={pinCancel}>
            Cancel
          </button>
        </Sheet>

        <div className="m-toasts">
          {toasts.map((t) => (
            <div className="m-toast" key={t.id}>
              <b>{t.title}</b>
              {t.body && <span>{t.body}</span>}
            </div>
          ))}
        </div>
      </div>
    </AuthContext.Provider>
  );
}
