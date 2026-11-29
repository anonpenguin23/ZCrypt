import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { overlay, short, Spinner } from "./ui";

/** Upper case takes the QR alphanumeric mode: a 2,008-character address drops from version 40 to about 30. */
function qrText(text: string): string {
  return /^[a-z0-9]+$/.test(text) ? text.toUpperCase() : text;
}

/**
 * Full-screen code for another phone to scan. Sized in DEVICE pixels, not CSS pixels: on a
 * 3x screen the modules can be 8 device pixels each (a third larger than the in-card code,
 * which is held to whole CSS pixels) and still land on the pixel grid the camera sees.
 */
export function QrFull({ text, onClose, children, exact = false }: { text: string; onClose: () => void; children?: React.ReactNode; /** Encode the text as it is (an Ethereum address must not be upper-cased). */ exact?: boolean }) {
  const [src, setSrc] = useState("");
  const [css, setCss] = useState(0);
  useEffect(() => {
    const dpr = Math.max(1, Math.round(window.devicePixelRatio || 1));
    const enc = exact ? text : qrText(text);
    const n = QRCode.create(enc, { errorCorrectionLevel: "L" }).modules.size + 8;
    const avail = Math.min(window.innerWidth, window.innerHeight - 230) * dpr;
    const scale = Math.max(1, Math.floor(avail / n));
    setCss((n * scale) / dpr);
    setSrc("");
    QRCode.toDataURL(enc, { margin: 4, scale, errorCorrectionLevel: "L", color: { dark: "#000000", light: "#ffffff" } })
      .then(setSrc)
      .catch(() => setSrc(""));
  }, [text, exact]);
  return overlay(
    <div className="m-qrfull" onClick={onClose} role="button" aria-label="Close">
      {src ? <img src={src} alt="Address QR code" style={{ width: css, height: css }} /> : <Spinner />}
      <div className="m-qrfull-addr">{short(text, 10, 8)}</div>
      {/* The buttons act on the address; a tap anywhere else closes the code. */}
      {children && <div className="m-qrfull-actions" onClick={(e) => e.stopPropagation()}>{children}</div>}
      <div className="m-qrfull-hint">Turn screen brightness up. Tap the code to close.</div>
    </div>
  );
}
