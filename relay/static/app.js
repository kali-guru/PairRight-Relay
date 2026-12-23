import { fileViewer, sendPart, sendWithProgress, sizeLabel } from "./files.js";
import {
  generate,
  unlock,
  identify,
  trust,
  seal,
  sealParts,
  pack,
  CHUNK,
  pairingDigits,
  openPackage,
  verifyReceipt,
  fingerprint,
  fileHeader,
} from "./crypto.js";

const $ = (id) => document.getElementById(id);
let me,
  mode,
  filter = "all",
  kind = "file",
  outgoing,
  incoming,
  snapshot,
  limits = { transfer: 25 * 1024 ** 2 },
  selected = [];
let urls = [],
  polling = false,
  working = false;

function node(tag, string) {
  const n = document.createElement(tag);
  n.textContent = string || "";
  return n;
}
function click(label, handler, style = "") {
  const b = node("button", label);
  b.className = style;
  b.type = "button";
  b.onclick = (event) => run(event, handler);
  return b;
}
function show(id, yes = true) {
  $(id).hidden = !yes;
}
function notify(message, error = false) {
  const target = error && $("detail").open ? "dialogError" : error ? "error" : "note";
  for (const id of ["dialogError", "error", "note"]) show(id, false);
  $(target).textContent = message;
  show(target, !!message);
  if (message && target !== "dialogError") $(target).scrollIntoView({ block: "nearest" });
}
function fail(e) {
  notify(
    e instanceof DOMException
      ? "The browser could not complete that operation. Check your keys and browser permissions."
      : e.message,
    true,
  );
}
async function run(event, action) {
  event.preventDefault();
  if (working) return;
  working = true;
  refreshVersion++;
  const b = event.submitter || event.currentTarget;
  const label = b.textContent;
  b.disabled = true;
  const timer = setTimeout(() => {
    if (!b.children.length) b.textContent = "Working…";
  }, 300);
  notify("");
  try {
    await action();
  } catch (e) {
    fail(e);
  } finally {
    clearTimeout(timer);
    if (b.textContent === "Working…") b.textContent = label;
    b.disabled = false;
    working = false;
  }
}
function on(id, action) {
  const el = $(id);
  el.addEventListener(el.tagName === "FORM" ? "submit" : "click", (e) => run(e, action));
}
async function api(route, payload = {}) {
  const res = await fetch("/api/" + route, {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": "application/json", "X-PairRight": "1" },
    body: JSON.stringify({ actor: me?.cert.id, ...payload }),
  });
  if (res.status === 401 && me) location.reload();
  if (!res.headers.get("content-type")?.includes("application/json"))
    throw new Error("Relay unavailable. Try again later.");
  const body = await res.json();
  if (!res.ok) throw new Error(body.error || "Request failed.");
  return body;
}
function modal(title, ...contents) {
  $("dialogTitle").textContent = title;
  $("content").replaceChildren(...contents);
  show("dialogError", false);
  if (!$("detail").open) $("detail").showModal();
}
$("close").onclick = () => $("detail").close();
$("detail").onclose = () => {
  $("content").replaceChildren();
  for (const url of urls) URL.revokeObjectURL(url);
  urls = [];
};
function keepURL(content, mime) {
  const blob = content instanceof Blob ? content : new Blob([content]);
  const url = URL.createObjectURL(blob.slice(0, blob.size, mime));
  urls.push(url);
  return url;
}
function download(name, bytes, mime = "application/octet-stream") {
  const a = node("a", "Download " + name);
  a.className = "download";
  a.download = name;
  a.href = keepURL(bytes, mime);
  return a;
}
const formatted = (value) =>
  value
    .toUpperCase()
    .match(/.{1,4}/g)
    .join(" ");
const time = (stamp) =>
  new Date(stamp * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
function pressed(id, key, value) {
  for (const button of $(id).children)
    button.setAttribute("aria-pressed", button.dataset[key] === value);
}
function saved(name, pending = false) {
  return "pairright.v1." + (pending ? "staged." : "active.") + name;
}
const load = (key) => JSON.parse(localStorage.getItem(key));
const store = (key, vault) => localStorage.setItem(key, JSON.stringify(vault));

function setMode(next) {
  mode = next;
  const restoring = mode === "restore",
    creating = mode === "create";
  pressed("modes", "mode", mode);
  $("formTitle").textContent = creating
    ? "Create your identity"
    : restoring
      ? "Restore your keys"
      : "Welcome back";
  $("formIntro").textContent = creating
    ? "Your private keys stay in this browser. Save a backup after setup to use another device."
    : restoring
      ? "Select the encrypted backup you saved from your account. It will be unlocked locally."
      : "Unlock the keys saved on this browser with your passphrase.";
  $("submitAuth").textContent = creating
    ? "Create account"
    : restoring
      ? "Restore and unlock"
      : "Unlock account";
  $("name").required = !restoring;
  $("name").disabled = restoring;
  $("backup").required = restoring;
  $("confirm").required = creating;
  $("password").autocomplete = creating ? "new-password" : "current-password";
  show("userLabel", !restoring);
  show("restoreLabel", restoring);
  show("restore", !restoring);
  show("confirmLabel", creating);
  $("password").value = $("confirm").value = "";
}
for (const button of $("modes").children)
  button.onclick = () => {
    if (!working) setMode(button.dataset.mode);
  };
$("restore").onclick = () => {
  if (!working) setMode("restore");
};
on("guide", () =>
  modal(
    "How it works",
    node(
      "p",
      "1. Both people create an account. Save an encrypted key backup and keep your passphrase somewhere safe.",
    ),
    node(
      "p",
      "2. Choose files or a message in Send. The other person can open Receive and make themselves visible, or enter your one-time pairing code.",
    ),
    node(
      "p",
      "3. Compare the pairing digits over a trusted call. The sender approves the recipient and sends the encrypted content.",
    ),
    node(
      "p",
      "4. The recipient opens the transfer in Receive. When verification succeeds, the browser signs a receipt. Packages expire after 24 hours.",
    ),
  ),
);
on("authority", async () => {
  const { root } = await api("root");
  modal(
    "Relay fingerprint",
    node("p", "Compare this SHA-256 fingerprint with the operator’s copy before creating an account."),
    node("code", formatted(await fingerprint(root))),
  );
});

on("login", async () => {
  const { root, limits: bounds } = await api("root");
  limits = bounds;
  const name = $("name").value,
    password = $("password").value;
  let vault, keys, cert;
  if (mode === "create") {
    if (password !== $("confirm").value) throw new Error("The passphrases do not match.");
    if (load(saved(name))) throw new Error("This browser already has keys for that name. Use Unlock.");
    vault = load(saved(name, true)) || (await generate(name, root, password));
    keys = await unlock(vault, root, password);
    // Stage before registration to preserve the key if the response is interrupted.
    store(saved(name, true), vault);
    try {
      cert = await identify(api, "create", null, keys);
    } catch (e) {
      if (e.message.startsWith("That name")) {
        // A lost registration response may have left the staged keys in use.
        try {
          cert = await identify(api, "unlock", keys);
        } catch (retry) {
          if (retry.message.includes("Signature verification failed"))
            localStorage.removeItem(saved(name, true));
          throw e;
        }
      } else throw e;
    }
  } else {
    if (mode === "restore") {
      const backup = $("backup").files[0];
      if (!backup || backup.size > 16384) throw new Error("Choose a PairRight backup.");
      vault = JSON.parse(await backup.text());
      keys = await unlock(vault, root, password);
      try {
        cert = await identify(api, "unlock", keys);
      } catch (e) {
        if (e.message.includes("expired or not yet valid")) {
          $("login").reset();
          return renewExpired(keys, vault);
        }
        throw e;
      }
    } else {
      const choices = [load(saved(name, true)), load(saved(name))].filter(Boolean);
      if (!choices.length)
        throw new Error(
          "No keys for that name in this browser. Restore your encrypted backup or use the original browser.",
        );
      for (const choice of choices) {
        vault = choice;
        keys = await unlock(vault, root, password);
        try {
          cert = await identify(api, "unlock", keys);
          break;
        } catch (e) {
          if (e.message.includes("expired or not yet valid")) {
            $("login").reset();
            return renewExpired(keys, vault);
          }
          if (choice === choices.at(-1)) throw e;
        }
      }
    }
  }
  enter(keys, vault, cert);
  if (mode === "create")
    notify("Account created. Click @" + me.name + " and save a key backup before leaving this browser.");
  await refresh();
});

function enter(keys, vault, cert) {
  store(saved(keys.name), vault);
  localStorage.removeItem(saved(keys.name, true));
  localStorage.setItem("pairright.last", keys.name);
  me = { ...keys, cert, vault };
  $("login").reset();
  $("profile").textContent = "@" + me.name;
  show("entry", false);
  show("visitor", false);
  show("member");
  show("workspace");
  show("sections");
  go("send", false);
  if (cert.end - Date.now() / 1000 < 7 * 86400)
    notify("Your certificate expires soon. Save your files and rotate your keys from your profile.");
}
async function lock() {
  try {
    await api("logout");
  } finally {
    location.reload();
  }
}
on("lock", lock);

function maintenance(keys, vault) {
  const options = node("details");
  const label = node("label", "Re-enter your key passphrase");
  const pass = node("input");
  pass.type = "password";
  pass.autocomplete = "current-password";
  pass.required = true;
  label.append(pass);
  const apply = async (action) => {
    const previous = await unlock(vault, keys.root, pass.value);
    const revoke = action === "revoke";
    if (
      !window.confirm(
        (revoke
          ? "Permanently disable this account?"
          : "Replace both keys and retire your current certificate?") +
          " This clears all current invitations, transfers and receipts for this account.",
      )
    )
      return;
    if (revoke) {
      await identify(api, action, previous);
      localStorage.removeItem(saved(previous.name));
      localStorage.removeItem(saved(previous.name, true));
      localStorage.removeItem("pairright.last");
      location.reload();
      return;
    }
    const nextVault = await generate(previous.name, previous.root, pass.value);
    const next = await unlock(nextVault, previous.root, pass.value);
    store(saved(next.name, true), nextVault);
    const cert = await identify(api, action, previous, next);
    store(saved(next.name), nextVault);
    localStorage.removeItem(saved(next.name, true));
    incoming = snapshot = null;
    enter(next, nextVault, cert);
    resetComposer(true);
    show("waiting", false);
    show("join");
    $("detail").close();
    notify("Certificate renewed. Save your new key backup from your profile now.");
    await refresh();
  };
  options.append(
    node("summary", "Rotate or revoke keys"),
    node(
      "p",
      "Save received files first. Rotation replaces both keys and requires a new backup. Revocation permanently disables the account. Both clear all active transfers, including receipts.",
    ),
    label,
    node("br"),
    click("Rotate keys", () => apply("rotate"), "secondary"),
    " ",
    click("Revoke account", () => apply("revoke"), "danger"),
  );
  return options;
}
function renewExpired(keys, vault) {
  modal(
    "Certificate expired",
    node("p", "You can renew for up to 30 days after expiry. Rotate your keys to continue."),
    maintenance(keys, vault),
  );
}
function certificateTools() {
  const panel = node("details");
  const summary = node("summary", "Verify a public certificate");
  const hint = node(
    "p",
    "Choose a PairRight public certificate (.json) from this relay. The browser checks its signature and asks the relay for current status.",
  );
  const input = node("input");
  input.type = "file";
  input.accept = ".json,application/json";
  input.setAttribute("aria-label", "PairRight public certificate");
  const result = node("p");
  result.setAttribute("role", "status");
  let attempt = 0;
  input.onchange = async () => {
    const version = ++attempt;
    result.textContent = "Checking certificate…";
    const file = input.files[0];
    if (!file || file.size > 16384 || !file.name.toLowerCase().endsWith(".json")) {
      result.textContent = "Select a public PairRight JSON certificate. A PDF is a document.";
      return;
    }
    try {
      const cert = JSON.parse(await file.text());
      await trust(me.root, cert, cert.id, api, { imported: true });
      if (version === attempt)
        result.textContent = "Valid certificate for @" + cert.name + " until " + time(cert.end) + ".";
    } catch {
      if (version === attempt)
        result.textContent =
          "Could not verify this certificate. Check the file, issuing relay and connection.";
    }
  };
  panel.append(summary, hint, input, result);
  return panel;
}

on("profile", async () => {
  const { keys } = await api("key-history").catch(() => ({ keys: null }));
  const backup = download(me.name + ".pairright", JSON.stringify(me.vault));
  backup.textContent = "Save encrypted key backup";
  const cert = download(me.name + "-public.json", JSON.stringify(me.cert, null, 2), "application/json");
  cert.className = "publicLink";
  cert.textContent = "Download public certificate (.json)";
  const history = node("details");
  history.append(node("summary", keys ? "Key history (" + keys.length + ")" : "Key history"));
  if (!keys) history.append(node("p", "Key history is unavailable. You can still save a local backup."));
  for (const k of keys || []) {
    history.append(node("p", k.state + " · " + time(k.start) + " – " + time(k.end)), node("code", k.id));
  }
  modal(
    "@" + me.name,
    node("p", "Certificate valid until " + time(me.cert.end)),
    node("strong", "Signing key fingerprint"),
    node("code", formatted(await fingerprint(me.sign))),
    node(
      "p",
      "Your keys stay in this browser. Keep your encrypted backup private and store your passphrase separately.",
    ),
    backup,
    cert,
    certificateTools(),
    history,
    maintenance(me, me.vault),
  );
});

function selectKind(next) {
  kind = next;
  pressed("types", "kind", kind);
  show("drop", kind !== "text");
  show("writing", kind === "text");
  $("file").accept = kind === "media" ? "image/*,video/*,audio/*" : "";
  showSelection();
}
function showSelection() {
  const total = selected.reduce((n, f) => n + f.size, 0);
  show("selection", !!selected.length && kind !== "text");
  $("total").textContent = selected.length + " selected · " + sizeLabel(total);
  $("picked").textContent = selected.length
    ? "Add more files"
    : kind === "media"
      ? "Choose photos, video or audio"
      : "Choose files or drop them here";
  $("fileList").replaceChildren(
    ...selected.map((file, i) => {
      const row = node("div");
      row.className = "fileRow";
      const fileName = node("span", file.name);
      fileName.title = file.name;
      const preview = click(
        "Preview",
        async () => {
          const viewer = await fileViewer({ name: file.name, blob: file }, 0, keepURL);
          modal("File preview", node("p", "This file is still on your device."), viewer);
        },
        "quiet preview",
      );
      preview.setAttribute("aria-label", "Preview " + file.name);
      const remove = click(
        "×",
        () => {
          selected.splice(i, 1);
          showSelection();
        },
        "quiet",
      );
      remove.setAttribute("aria-label", "Remove " + file.name);
      row.append(fileName, node("small", sizeLabel(file.size)), preview, remove);
      return row;
    }),
  );
}
function addFiles(files) {
  if (!files.length || working) return;
  try {
    const batch = [...selected, ...files];
    fileHeader(batch, limits.transfer);
    selected = batch;
    showSelection();
    notify("");
  } catch (e) {
    fail(e);
  }
}
$("file").onchange = (e) => {
  addFiles(e.target.files);
  e.target.value = "";
};
$("drop").ondragover = (e) => {
  e.preventDefault();
  $("drop").classList.add("over");
};
$("drop").ondragleave = () => $("drop").classList.remove("over");
$("drop").ondrop = (e) => {
  e.preventDefault();
  $("drop").classList.remove("over");
  addFiles(e.dataTransfer.files);
};
on("clear", () => {
  selected = [];
  showSelection();
});
$("message").oninput = () =>
  ($("length").textContent = $("message").value.length.toLocaleString() + " / 16,000");
$("composer").onsubmit = (e) => e.preventDefault();
for (const button of $("types").children)
  button.onclick = () => {
    if (!working) selectKind(button.dataset.kind);
  };

function resetComposer(clear = false) {
  outgoing = null;
  if (clear) {
    selected = [];
    $("composer").reset();
    $("message").oninput();
    selectKind("file");
  }
  show("composer");
  show("choose");
  show("summary", false);
  show("pending", false);
  show("sendDot", false);
  $("sendingList").replaceChildren();
  $("code").textContent = "";
  $("matched").checked = false;
}
async function startTransfer(target) {
  const item = kind === "text" ? $("message").value : [...selected];
  if (!(typeof item === "string" ? item.trim() : item.length)) {
    (kind === "text" ? $("message") : $("file")).focus();
    throw new Error("Choose files or write a message before picking a recipient.");
  }
  const info = target ? await api("request", { recipient: target.id }) : await api("invite");
  outgoing = { ...info, item, target };
  $("sending").textContent =
    kind === "text"
      ? "Private message"
      : item.length +
        " " +
        (item.length === 1 ? "file" : "files") +
        " · " +
        sizeLabel(fileHeader(item).total);
  if (Array.isArray(item)) $("sendingList").replaceChildren(...item.map((f) => node("p", f.name)));
  if (target) $("requestedName").textContent = "Request sent to @" + target.name;
  else $("code").textContent = formatted(info.code);
  show("composer", false);
  show("summary");
  show("choose", false);
  show("pending");
  show("codeView", !target);
  show("requestView", !!target);
  show("approveView", false);
  countdown();
  await refresh();
}
on("invite", () => startTransfer());
on("copy", async () => {
  await navigator.clipboard.writeText(outgoing.code);
  notify("Pairing code copied.");
});
on("join", async () => {
  const code = $("pair").value.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[A-Z2-9]{12}$/.test(code)) throw new Error("Enter all 12 characters of the pairing code.");
  incoming = await api("join", { code });
  $("pair").value = "";
  await refresh();
});
on("visibility", async () => {
  const { until } = await api("visibility", { enabled: !snapshot?.visible_until });
  await refresh();
  notify(
    until
      ? "You are visible to signed-in users on this relay for up to five minutes."
      : "You are hidden. Pending requests were closed.",
  );
});
async function cancelTransfer(id) {
  await api("cancel", { id });
  if (id === outgoing?.id) resetComposer();
  if (id === incoming?.id) incoming = null;
  await refresh();
}
on("cancel", () => cancelTransfer(outgoing.id));
on("leave", () => cancelTransfer(incoming.id));
$("matched").onchange = () => ($("approve").disabled = !$("matched").checked || working);

async function deliver(entry, peer, item, report) {
  const plain = pack(item, limits.transfer);
  let packet, result;
  if (plain.size <= CHUNK) {
    packet = await seal(me, entry, peer, plain, api);
    result = await sendWithProgress(packet, me.cert.id, report);
  } else {
    await api("begin", { id: entry.id, recipient: entry.recipient, size: plain.size });
    packet = await sealParts(me, entry, peer, plain, api, async (position, bytes, count) => {
      const progress = (share) => report((position + share) / count);
      return (await sendPart(entry.id, me.cert.id, position, bytes, progress)).digest;
    });
    result = await api("finish", packet);
  }
  if (packet.digest !== result.digest) throw new Error("Relay returned an unexpected digest.");
}
on("approve", async () => {
  if (!$("matched").checked || !outgoing?.peer) throw new Error("Compare the pairing digits first.");
  const { item, entry, peer } = outgoing;
  show("upload");
  $("progress").removeAttribute("value");
  $("progressText").textContent = "Encrypting on your device…";
  $("matched").disabled = true;
  $("cancel").disabled = true;
  try {
    await deliver(entry, peer, item, (share) => {
      const percent = Math.floor(100 * share);
      $("progress").value = percent;
      $("progressText").textContent =
        percent === 100 ? "Confirming delivery…" : "Uploading encrypted package · " + percent + "%";
    });
    resetComposer(true);
    notify("Encrypted and sent to @" + peer.name + ". Check Sent history for their signed receipt.");
    await refresh();
  } finally {
    $("matched").disabled = false;
    $("cancel").disabled = false;
    show("upload", false);
  }
});

function remaining(stamp) {
  const n = Math.max(0, stamp - Math.floor(Date.now() / 1000));
  return Math.floor(n / 60) + ":" + String(n % 60).padStart(2, "0");
}
function countdown() {
  if (outgoing) $("expires").textContent = "Expires in " + remaining(outgoing.expires);
  if (incoming?.expires) $("receiveExpires").textContent = "Expires in " + remaining(incoming.expires);
  if (snapshot?.visible_until)
    $("visibilityState").textContent = "Visible · " + remaining(snapshot.visible_until);
}
setInterval(countdown, 1000);

function renderDiscovery() {
  const { available, offers, visible_until, certificates } = snapshot;
  const people = $("people");
  const incomingOffers = offers.filter((t) => t.recipient === me.cert.id);
  $("receiverName").textContent = "@" + me.name;
  $("visibility").textContent = visible_until ? "Stop visibility" : "Make me visible";
  $("visibility").disabled = !!incoming;
  $("audience").textContent = visible_until
    ? "People signed in to this relay can see your username. Accept only requests you expect."
    : incoming
      ? "You are paired. New requests are off until the transfer finishes."
      : "Let other users on this relay see your username and request a transfer for five minutes.";
  $("receivePage").classList.toggle("visible", !!visible_until);
  if (!visible_until) $("visibilityState").textContent = "Hidden";
  countdown();
  show("requests", !!incomingOffers.length);
  $("offers").replaceChildren(
    ...incomingOffers.map((t) => {
      const row = node("div");
      row.className = "row";
      const peer = certificates[t.sender];
      const meta = node("div");
      meta.append(
        node("strong", "@" + peer.name + " wants to send you something"),
        node("small", "Request expires " + time(t.expires)),
      );
      row.append(
        meta,
        click("Decline", () => cancelTransfer(t.id), "secondary"),
        click("Accept", async () => {
          await trust(me.root, peer, t.sender, api);
          incoming = await api("accept", { id: t.id });
          await refresh();
        }),
      );
      return row;
    }),
  );
  people.replaceChildren(
    ...available.map((peer) => {
      const b = click("", () => startTransfer(peer), "person");
      const avatar = node("span", peer.name[0].toUpperCase());
      avatar.className = "avatar";
      avatar.setAttribute("aria-hidden", "true");
      b.append(avatar, node("strong", "@" + peer.name), node("small", "Request"));
      b.setAttribute("aria-label", "Request transfer to @" + peer.name);
      return b;
    }),
  );
  if (!available.length) {
    const hint = node("div");
    hint.className = "noPeers";
    hint.append(
      node("strong", "No one is visible yet"),
      node("p", "Ask the recipient to open Receive and select Make me visible."),
    );
    people.append(hint);
  }
}

async function compare(entry, peer) {
  const sender = entry.sender === me.cert.id;
  await trust(me.root, peer, sender ? entry.recipient : entry.sender, api);
  const ids = sender ? [me.cert, peer] : [peer, me.cert];
  return formatted(await pairingDigits(entry, ...ids));
}
async function updatePairing({ entries, certificates, offers }, version) {
  if (outgoing) {
    const entry = entries.find((t) => t.id === outgoing.id);
    const pending = offers.some((t) => t.id === outgoing.id);
    if (!pending && (!entry || entry.sent)) {
      resetComposer(!!entry?.sent);
      notify(
        entry?.sent
          ? "This transfer has been sent."
          : "Pairing expired, declined or canceled. Your selection is still here.",
      );
    } else if (entry?.recipient && !outgoing.peer) {
      if (outgoing.target && outgoing.target.id !== entry.recipient)
        throw new Error("Unexpected recipient. Cancel the transfer.");
      const peer = certificates[entry.recipient];
      const digits = await compare(entry, peer);
      if (version !== refreshVersion || outgoing?.id !== entry.id) return;
      Object.assign(outgoing, { peer, entry, expires: entry.expires });
      $("joinedName").textContent = "@" + peer.name + " joined";
      $("compare").textContent = digits;
      $("matched").checked = false;
      $("approve").disabled = true;
      $("approve").textContent = "Approve and send to @" + peer.name;
      show("codeView", false);
      show("requestView", false);
      show("approveView");
      show("sendDot", page !== "send");
      if (page !== "send") notify("Your recipient is ready. Open Send to compare the pairing digits.");
    }
  }
  const paired = entries.find((t) => t.recipient === me.cert.id && !t.sent);
  if (!paired) {
    if (incoming) {
      const arrived = entries.some((t) => t.id === incoming.id && t.sent);
      notify(arrived ? "Encrypted transfer received. Open it in Receive." : "The pairing closed.");
    }
    incoming = null;
    show("join");
    show("waiting", false);
  } else if (!incoming?.ready || incoming.id !== paired.id) {
    const peer = certificates[paired.sender];
    const digits = await compare(paired, peer);
    if (version !== refreshVersion) return;
    $("waitingName").textContent = "Paired with @" + peer.name;
    $("waitingDigits").textContent = digits;
    incoming = { id: paired.id, expires: paired.expires, ready: true };
    show("join", false);
    show("waiting");
  }
}
async function fetchPart(id, position) {
  const res = await fetch("/api/fetch", {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": "application/json", "X-PairRight": "1" },
    body: JSON.stringify({ actor: me.cert.id, id, position }),
  });
  if (!res.ok) throw new Error((await res.json()).error || "Request failed.");
  return res.arrayBuffer();
}
async function view(t) {
  const packet = await api("open", { id: t.id });
  const item = await openPackage(me, t, packet, api, (position) => fetchPart(t.id, position));
  const contents = [node("p", "Verified sender @" + packet.cert.name + " · " + time(t.sent))];
  let title;
  if (item.text !== undefined) {
    title = "Verified message";
    contents.push(
      node("pre", item.text),
      click("Copy message", async () => {
        await navigator.clipboard.writeText(item.text);
        $("detail").close();
        notify("Message copied.");
      }),
    );
  } else {
    const { files } = item;
    title = files.length === 1 ? "Verified file" : files.length + " verified files";
    const views = await Promise.all(
      files.map((file, index) => fileViewer(file, index, keepURL, download)),
    );
    contents.push(...views);
  }
  const status = node("p", "Signing receipt…");
  modal(title, ...contents, status);
  try {
    await api("receipt", { id: t.id, receipt: item.receipt });
    status.textContent = "Signed verification receipt sent.";
  } catch {
    status.textContent = "Verified locally. Reopen to retry sending the receipt.";
  }
  await refresh();
}

async function receiptDetails(t, peer) {
  await verifyReceipt(me, t, peer, api);
  const signedCert = ({ name, id, sign, wrap, proof, start, end }) => ({
    name,
    id,
    sign,
    wrap,
    proof,
    start,
    end,
  });
  const { id, sender, recipient, iv, wrapped, digest, signature, receipt } = t;
  const transfer = { id, sender, recipient, iv, wrapped, digest, signature, receipt };
  modal(
    "Verified receipt",
    node(
      "p",
      "@" +
        peer.name +
        " signed a confirmation for this encrypted package. This shows their device acknowledged verification.",
    ),
    node("strong", "Encrypted package SHA-256"),
    node("code", t.digest),
    node("p", "Recorded by the relay on " + time(t.received)),
    download(
      "receipt-" + t.id + ".json",
      JSON.stringify(
        {
          version: 1,
          transfer,
          recipient: signedCert(peer),
          sender: signedCert(me.cert),
          root: me.root,
        },
        null,
        2,
      ),
    ),
  );
}

let page = "send";
function go(next, focus = true) {
  page = next;
  pressed("sections", "page", next);
  for (const name of ["send", "receive", "history"]) show(name + "Page", name === page);
  $("pageTitle").textContent = { send: "Send", receive: "Receive", history: "Transfer history" }[next];
  if (next === "send") show("sendDot", false);
  if (focus) {
    notify("");
    $("pageTitle").focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  }
  if (snapshot) renderLists();
}
for (const button of $("sections").children) button.onclick = () => go(button.dataset.page);
function historyPage(direction) {
  filter = direction;
  $("search").value = "";
  pressed("filters", "filter", direction);
  go("history");
}
$("allSent").onclick = () => historyPage("out");
$("allReceived").onclick = () => historyPage("in");
$("search").oninput = () => {
  if (snapshot) renderLists();
};
for (const b of $("filters").children)
  b.onclick = () => {
    filter = b.dataset.filter;
    pressed("filters", "filter", filter);
    if (snapshot) renderLists();
  };

function transferRow(t) {
  const sent = t.sender === me.cert.id;
  const peer = snapshot.certificates[sent ? t.recipient : t.sender];
  const row = node("div"),
    meta = node("div");
  row.className = "row";
  const icon = node("span", sent ? "↗" : "↙");
  icon.className = "direction " + (sent ? "out" : "in");
  icon.setAttribute("aria-hidden", "true");
  const label = peer ? (sent ? "To @" : "From @") + peer.name : "Pairing invitation";
  const when = (t.sent ? "Expires " : "Pair by ") + time(t.expires);
  meta.append(
    node("strong", label),
    node("small", t.sent ? sizeLabel(t.byte_size) + " encrypted · " + when : when),
  );
  row.append(icon, meta);
  if (!t.sent) {
    const active = outgoing?.id === t.id || incoming?.id === t.id;
    if (!sent && snapshot.offers.some((offer) => offer.id === t.id))
      row.append(click("View request", () => go("receive"), "secondary"));
    else if (active) row.append(click("View pairing", () => go(sent ? "send" : "receive"), "secondary"));
    else row.append(click("Cancel invitation", () => cancelTransfer(t.id), "secondary"));
  } else if (!sent) {
    if (!t.received) meta.firstChild.append(node("span", "New"));
    row.append(
      click(t.received ? "Open again" : "Open & verify", () => view(t), t.received ? "secondary" : ""),
    );
  } else if (t.receipt) {
    row.append(click("Check signed receipt", () => receiptDetails(t, peer), "secondary"));
  } else {
    const badge = node("span", "Awaiting receipt");
    badge.className = "badge";
    row.append(badge);
  }
  return row;
}
function list(id, rows, empty) {
  const fragment = document.createDocumentFragment();
  for (const row of rows) fragment.append(transferRow(row));
  if (!rows.length) {
    const p = node("p", empty);
    p.className = "empty";
    fragment.append(p);
  }
  $(id).replaceChildren(fragment);
}
function renderLists() {
  const { entries, certificates, offers } = snapshot;
  const received = entries.filter((t) => t.sent && t.recipient === me.cert.id);
  const count =
    received.filter((t) => !t.received).length + offers.filter((t) => t.recipient === me.cert.id).length;
  $("count").textContent = String(count);
  show("count", count > 0);
  if (page === "send") {
    list(
      "recent",
      entries.filter((t) => t.sent && t.sender === me.cert.id).slice(0, 3),
      "No transfers sent in the last 24 hours.",
    );
  } else if (page === "receive") {
    list("inbox", received, "No files or messages received in the last 24 hours.");
  } else {
    const query = $("search").value.trim().toLowerCase().replace(/^@/, "");
    const rows = [...offers, ...entries]
      .sort((a, b) => (b.sent || b.created) - (a.sent || a.created))
      .filter((t) => {
        const sent = t.sender === me.cert.id;
        const name = certificates[sent ? t.recipient : t.sender]?.name || "";
        return (filter === "all" || (filter === "out") === sent) && name.includes(query);
      });
    list("history", rows, query ? "No transfers match that username." : "No transfers in this view.");
  }
}

let refreshVersion = 0;
async function refresh() {
  const version = ++refreshVersion;
  const state = await api("list");
  if (version !== refreshVersion) return;
  const changed = JSON.stringify(state) !== JSON.stringify(snapshot);
  if (!changed) return;
  const prior = snapshot;
  await updatePairing(state, version);
  if (version !== refreshVersion) return;
  snapshot = state;
  renderDiscovery();
  renderLists();
  if (
    page !== "receive" &&
    state.offers.some((t) => t.recipient === me.cert.id && !prior?.offers.some((old) => old.id === t.id))
  ) {
    notify("New transfer request. Open Receive to accept or decline.");
  }
}
async function poll() {
  if (!me || document.hidden || polling || working) return;
  polling = true;
  try {
    await refresh();
  } catch (e) {
    fail(e);
  } finally {
    polling = false;
  }
}
setInterval(poll, 3000);
document.addEventListener("visibilitychange", poll);

if (!globalThis.isSecureContext || !crypto.subtle) {
  $("submitAuth").disabled = true;
  notify("Open this app over HTTPS or on localhost to enable browser encryption.", true);
} else {
  try {
    const previous = localStorage.getItem("pairright.last");
    setMode(previous ? "unlock" : "create");
    if (previous) $("name").value = previous;
  } catch {
    notify("Allow site storage so the browser can save your encrypted keys.", true);
  }
}
