import { hash } from "./crypto.js";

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
export async function fileViewer(file, index, keepURL, download) {
  const { bytes, name } = file;
  const ext = name.split(".").pop().toLowerCase();
  const mime = previewTypes.get(ext);
  const panel = element("details");
  panel.className = "filePanel";
  panel.open = index === 0;
  const title = element("summary", name);
  title.append(element("small", " · " + sizeLabel(bytes.length)));
  panel.append(title);
  if (mime) {
    const type = mime.split("/")[0];
    const media = element(type === "image" ? "img" : type);
    media.controls = true;
    media.preload = "metadata";
    media.alt = name;
    media.src = keepURL(bytes, mime);
    media.onerror = () =>
      media.replaceWith(element("small", "Preview unavailable. You can still download the file."));
    panel.append(media);
  } else if (["txt", "md", "csv", "log", "json"].includes(ext)) {
    panel.append(element("pre", new TextDecoder().decode(bytes.subarray(0, 65536))));
    if (bytes.length > 65536) panel.append(element("small", "Preview limited to the first 64 KiB."));
  } else if (ext === "pdf" && new TextDecoder().decode(bytes.subarray(0, 5)) === "%PDF-") {
    const pdf = element("a", "Open PDF in a new tab");
    pdf.href = keepURL(bytes, "application/pdf");
    pdf.rel = "noopener noreferrer";
    pdf.target = "_blank";
    panel.append(pdf);
  }
  const details = element("div");
  details.className = "fileHash";
  details.append(element("small", "Original file · SHA-256"), element("code", await hash(bytes)));
  panel.append(details);
  if (download) panel.append(download(name, bytes));
  return panel;
}

export function sendWithProgress(packet, actor, report) {
  // fetch has no widely supported upload progress event. Use the same
  // authenticated JSON endpoint and same-origin request header here.
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/send");
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.setRequestHeader("X-PairRight", "1");
    xhr.responseType = "json";
    xhr.timeout = 180000;
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) report(Math.floor((100 * e.loaded) / e.total));
    };
    xhr.onload = () => {
      if (xhr.status === 401) location.reload();
      if (xhr.status === 200 && xhr.response?.digest) resolve(xhr.response);
      else reject(new Error(xhr.response?.error || "Unable to send. Check the relay and try again."));
    };
    xhr.onerror = xhr.ontimeout = () =>
      reject(new Error("Connection interrupted. Check Sent history before retrying."));
    xhr.send(JSON.stringify({ ...packet, actor }));
  });
}
