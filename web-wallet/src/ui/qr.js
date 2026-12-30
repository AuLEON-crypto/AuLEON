// QR code: draw (qrcode-generator -> canvas) and scan (BarcodeDetector, falling back to jsQR). Camera needs https or localhost.
import qrcode from "qrcode-generator";
import jsQR from "jsqr";

export function qrCanvas(text, px = 240) {
  const q = qrcode(0, "M");
  q.addData(text);
  q.make();
  const n = q.getModuleCount(), quiet = 2, cell = Math.max(1, Math.floor(px / (n + quiet * 2)));
  const size = cell * (n + quiet * 2);
  const c = document.createElement("canvas");
  c.width = c.height = size;
  const g = c.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, size, size);
  g.fillStyle = "#000";
  for (let r = 0; r < n; r++) for (let col = 0; col < n; col++) if (q.isDark(r, col)) g.fillRect((col + quiet) * cell, (r + quiet) * cell, cell, cell);
  c.setAttribute("role", "img");
  c.setAttribute("aria-label", "QR code");
  c.style.width = c.style.height = "min(240px, 100%)";
  return c;
}

export const canScan = () => !!navigator.mediaDevices?.getUserMedia;

/** Opens the camera, calls onText(text) once with the first QR found (or repeatedly when `continuous` is set); returns stop(). */
export async function startScan(video, onText, onError, { continuous = false } = {}) {
  let stream, stopped = false, timer, lastText = null, lastTime = 0;
  const stop = () => { stopped = true; clearTimeout(timer); stream?.getTracks().forEach((t) => t.stop()); video.srcObject = null; };
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    video.srcObject = stream; video.setAttribute("playsinline", ""); await video.play();
  } catch (e) { stop(); onError(e.name === "NotAllowedError" ? "camera permission denied" : "camera unavailable (needs https or localhost)"); return stop; }
  const detector = "BarcodeDetector" in globalThis ? new globalThis.BarcodeDetector({ formats: ["qr_code"] }) : null;
  const canvas = document.createElement("canvas"), g = canvas.getContext("2d", { willReadFrequently: true });
  const tick = async () => {
    if (stopped) return;
    if (video.readyState >= 2 && video.videoWidth) {
      try {
        let text = null;
        if (detector) text = (await detector.detect(video))[0]?.rawValue ?? null;
        else {
          canvas.width = video.videoWidth; canvas.height = video.videoHeight;
          g.drawImage(video, 0, 0);
          text = jsQR(g.getImageData(0, 0, canvas.width, canvas.height).data, canvas.width, canvas.height)?.data ?? null;
        }
        if (text) {
          if (!continuous) { stop(); onText(text); return; }
          const now = Date.now();
          if (text !== lastText || now - lastTime > 800) { lastText = text; lastTime = now; onText(text); }
        }
      } catch { /* keep trying */ }
    }
    timer = setTimeout(tick, 200);
  };
  tick();
  return stop;
}
