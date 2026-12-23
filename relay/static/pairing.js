// QR codes carry the one-time code and a commitment to the sender's keys. The data sits
// after # in the address, which browsers never send to a server.
import encodeQR from "./vendor/qr.js";

const CODE = /^[2-9A-HJ-NP-Z]{12}$/;
export const cleanCode = (value) => value.toUpperCase().replace(/[\s-]/g, "");

export function pairingLink(origin, code, mark) {
  return `${origin}/#pair=${code}&from=${mark}`;
}

export function readPairing(value) {
  const plain = cleanCode(value);
  if (CODE.test(plain)) return { code: plain };
  const at = value.indexOf("#");
  if (at < 0) return null;
  const fields = new URLSearchParams(value.slice(at + 1));
  const code = cleanCode(fields.get("pair") || "");
  const from = fields.get("from") || "";
  return CODE.test(code) && /^[0-9a-f]{32}$/.test(from) ? { code, from } : null;
}

export function drawQR(value, label) {
  const rows = encodeQR(value, "raw", { ecc: "medium", border: 3 });
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", `0 0 ${rows.length} ${rows.length}`);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  const path = document.createElementNS(namespace, "path");
  path.setAttribute(
    "d",
    rows.flatMap((row, y) => row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : ""))).join(""),
  );
  svg.append(path);
  return svg;
}

const canvas = () => document.createElement("canvas");
async function readImage(source, width, height, surface) {
  const { decodeQR } = await import("./vendor/qr-decode.js");
  const scale = Math.min(1, 720 / Math.max(width, height));
  surface.width = Math.round(width * scale);
  surface.height = Math.round(height * scale);
  const context = surface.getContext("2d", { willReadFrequently: true });
  context.drawImage(source, 0, 0, surface.width, surface.height);
  try {
    return readPairing(decodeQR(context.getImageData(0, 0, surface.width, surface.height)));
  } catch {
    return null;
  }
}

export async function scanFile(file) {
  const bitmap = await createImageBitmap(file);
  try {
    return await readImage(bitmap, bitmap.width, bitmap.height, canvas());
  } finally {
    bitmap.close();
  }
}

// Frames are read on this device and dropped. Returns a function that stops the camera.
export async function scanCamera(video, found) {
  const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
  let active = true;
  const stop = () => {
    active = false;
    for (const track of stream.getTracks()) track.stop();
  };
  video.srcObject = stream;
  const surface = canvas();
  (async () => {
    await video.play().catch(() => {});
    while (active) {
      await new Promise((resolve) => setTimeout(resolve, 180));
      if (!active || !video.videoWidth) continue;
      const result = await readImage(video, video.videoWidth, video.videoHeight, surface);
      if (result && active) {
        stop();
        found(result);
      }
    }
  })();
  return stop;
}
