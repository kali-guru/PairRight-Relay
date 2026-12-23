import { t } from "./i18n.js";
import { hashBlob } from "./sha256.js";

export function sizeLabel(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return Math.ceil(n / 1024) + " KiB";
  return (n / 1048576).toFixed(1) + " MiB";
}
const previewTypes = new Map([
  ["png", "image/png"],
  ["jpg", "image/jpeg"],
  ["jpeg", "image/jpeg"],
  ["gif", "image/gif"],
  ["webp", "image/webp"],
  ["webm", "video/webm"],
  ["mp4", "video/mp4"],
  ["mp3", "audio/mpeg"],
  ["wav", "audio/wav"],
  ["ogg", "audio/ogg"],
]);

function element(type, label = "") {
  const el = document.createElement(type);
  el.textContent = label;
  return el;
}

// Treat received names and text as data. Never navigate to HTML, SVG or
// arbitrary content types supplied by the sender.
export async function fileViewer({ name, blob }, index, keepURL, download) {
  const ext = name.split(".").pop().toLowerCase();
  const mime = previewTypes.get(ext);
  const panel = element("details");
  panel.className = "filePanel";
  panel.open = index === 0;
  const title = element("summary", name);
  title.append(element("small", sizeLabel(blob.size)));
  panel.append(title);
  if (mime) {
    const type = mime.split("/")[0];
    const media = element(type === "image" ? "img" : type);
    media.controls = true;
    media.preload = "metadata";
    media.alt = name;
    media.src = keepURL(blob, mime);
    media.onerror = () =>
      media.replaceWith(element("small", t("Preview unavailable. You can still download the file.")));
    panel.append(media);
  } else if (["txt", "md", "csv", "log", "json"].includes(ext)) {
    panel.append(element("pre", new TextDecoder().decode(await blob.slice(0, 65536).arrayBuffer())));
    if (blob.size > 65536) panel.append(element("small", t("Preview limited to the first 64 KiB.")));
  } else if (ext === "pdf" && (await blob.slice(0, 5).text()) === "%PDF-") {
    const pdf = element("a", t("Open PDF in a new tab"));
    pdf.href = keepURL(blob, "application/pdf");
    pdf.rel = "noopener noreferrer";
    pdf.target = "_blank";
    panel.append(pdf);
  }
  const details = element("div");
  details.className = "fileHash";
  details.append(element("small", t("Original file SHA-256")), element("code", await hashBlob(blob)));
  panel.append(details);
  if (download) panel.append(download(name, blob));
  return panel;
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
class Retry extends Error {}

function post(route, headers, body, report) {
  // fetch has no widely supported upload progress event.
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/" + route);
    xhr.setRequestHeader("X-PairRight", "1");
    for (const [name, value] of Object.entries(headers)) xhr.setRequestHeader(name, value);
    xhr.responseType = "json";
    xhr.timeout = 180000;
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) report(e.loaded / e.total);
    };
    xhr.onload = () => {
      if (xhr.status === 401) location.reload();
      if (xhr.status === 200 && xhr.response?.digest) return resolve(xhr.response);
      const Kind = xhr.status === 503 ? Retry : Error;
      reject(new Kind(xhr.response?.error || "Unable to send. Check the relay and try again."));
    };
    xhr.onerror = xhr.ontimeout = () =>
      reject(new Retry("Connection interrupted. Check Sent history before retrying."));
    xhr.send(body);
  });
}

export function sendWithProgress(packet, actor, report) {
  const body = JSON.stringify({ ...packet, actor });
  return post("send", { "Content-Type": "application/json" }, body, report);
}

// A part can be repeated safely, so a dropped connection only costs that part.
export async function sendPart(id, actor, position, bytes, report) {
  const headers = {
    "Content-Type": "application/octet-stream",
    "X-PairRight-Actor": actor,
    "X-PairRight-Transfer": id,
    "X-PairRight-Part": String(position),
  };
  for (let attempt = 0; ; attempt++) {
    try {
      return await post("part", headers, bytes, report);
    } catch (e) {
      if (!(e instanceof Retry) || attempt === 5) throw e;
      await wait(500 * 2 ** attempt);
    }
  }
}
