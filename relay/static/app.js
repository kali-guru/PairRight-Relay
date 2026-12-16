import {
  generate,
  unlock,
  identify,
  trust,
  seal,
  openPackage,
  verifyReceipt,
  fingerprint,
  hash,
  MAX,
} from "./crypto.js";

const $ = (id) => document.getElementById(id);
let me,
  mode,
  filter = "all",
  kind = "file",
  outgoing,
  incoming,
  snapshot,
  selected;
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
function download(name, bytes, mime = "application/octet-stream") {
  const a = node("a", "Download " + name);
  a.className = "download";
  a.download = name;
  a.href = URL.createObjectURL(new Blob([bytes], { type: mime }));
  urls.push(a.href);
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
      "2. The sender chooses a file or message and shares a one-time code privately. The recipient enters it in Receive.",
    ),
    node(
      "p",
      "3. Compare the pairing digits over a trusted call. The sender approves the recipient and sends the encrypted content.",
    ),
    node(
      "p",
      "4. The recipient opens the transfer in Inbox. When verification succeeds, the browser signs a receipt. Packages expire after 24 hours.",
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
  const { root } = await api("root");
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
    enter(next, nextVault, cert);
    outgoing = incoming = snapshot = selected = null;
    show("pending", false);
    show("waiting", false);
    show("composer");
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
on("profile", async () => {
  const backup = download(me.name + ".pairright", JSON.stringify(me.vault));
  backup.textContent = "Save encrypted key backup";
  modal(
    "@" + me.name,
    node("p", "Certificate valid until " + time(me.cert.end)),
    node("strong", "Signing key fingerprint"),
    node("code", formatted(await fingerprint(me.sign))),
    node(
      "p",
      "Your keys are saved in this browser. Store a backup separately from your passphrase. Lost keys or forgotten passphrases cannot be recovered by the relay.",
    ),
    backup,
    maintenance(me, me.vault),
  );
});

function chooseFile(file) {
  if (!file || !file.size || file.size > MAX) {
    selected = null;
    $("picked").textContent = "Choose a file or drop it here";
    return notify("Choose a non-empty file up to 25 MiB.", true);
  }
  selected = file;
  $("picked").textContent = file.name + " · " + Math.ceil(file.size / 1024).toLocaleString() + " KiB";
  notify("");
}
$("file").onchange = (e) => chooseFile(e.target.files[0]);
$("drop").ondragover = (e) => {
  e.preventDefault();
  $("drop").classList.add("over");
};
$("drop").ondragleave = () => $("drop").classList.remove("over");
$("drop").ondrop = (e) => {
  e.preventDefault();
  $("drop").classList.remove("over");
  chooseFile(e.dataTransfer.files[0]);
};
for (const button of $("types").children)
  button.onclick = () => {
    if (working) return;
    kind = button.dataset.kind;
    pressed("types", "kind", kind);
    show("drop", kind === "file");
    show("writing", kind === "text");
  };
on("composer", async () => {
  const item = kind === "file" ? selected : $("message").value;
  if (!item || (typeof item === "string" && !item.trim()))
    throw new Error("Choose a file or write a message first.");
  outgoing = { ...(await api("invite")), item };
  $("sending").textContent = kind === "text" ? "Private text message" : item.name;
  $("code").textContent = formatted(outgoing.code);
  show("composer", false);
  show("pending");
  show("codeView");
  show("approveView", false);
  await refresh();
});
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
on("cancel", async () => {
  await api("cancel", { id: outgoing.id });
  outgoing = null;
  show("composer");
  show("pending", false);
  await refresh();
});
on("leave", async () => {
  await api("cancel", { id: incoming.id });
  incoming = null;
  show("join");
  show("waiting", false);
  await refresh();
});
$("matched").onchange = () => ($("approve").disabled = !$("matched").checked);
on("approve", async () => {
  if (!$("matched").checked || !outgoing?.peer) throw new Error("Compare the pairing digits first.");
  const { item, entry, peer } = outgoing;
  const packet = await seal(me, entry, peer, item, api);
  const result = await api("send", packet);
  if (packet.digest !== result.digest) throw new Error("Relay returned an unexpected digest.");
  outgoing = null;
  selected = null;
  $("composer").reset();
  $("picked").textContent = "Choose a file or drop it here";
  show("pending", false);
  show("composer");
  notify("Encrypted and sent to @" + peer.name + ". Their signed receipt will appear in Activity.");
  await refresh();
});

async function compare(entry, peer) {
  const sender = entry.sender === me.cert.id;
  await trust(me.root, peer, sender ? entry.recipient : entry.sender, api);
  const ids = sender ? [me.cert, peer] : [peer, me.cert];
  const input = JSON.stringify([
    "pairright/1",
    "compare",
    entry.id,
    ...ids.map((c) => [c.id, c.sign, c.wrap]),
  ]);
  const digest = await hash(new TextEncoder().encode(input));
  const digits = String(parseInt(digest.slice(0, 12), 16) % 100000000).padStart(8, "0");
  return formatted(digits);
}
async function updatePairing({ entries, certificates }) {
  if (outgoing) {
    const entry = entries.find((t) => t.id === outgoing.id);
    if (!entry || entry.sent) {
      outgoing = null;
      show("composer");
      show("pending", false);
      notify("The pairing closed. Check Activity before creating a new code.");
    } else if (entry.recipient && !outgoing.peer) {
      const peer = certificates[entry.recipient];
      const digits = await compare(entry, peer);
      if (outgoing?.id !== entry.id) return;
      Object.assign(outgoing, { peer, entry });
      $("joinedName").textContent = "@" + peer.name + " joined";
      $("compare").textContent = digits;
      $("matched").checked = false;
      $("approve").disabled = true;
      $("approve").textContent = "Approve and send to @" + peer.name;
      show("codeView", false);
      show("approveView");
    }
  }
  const pending = entries.find((t) => t.recipient === me.cert.id && !t.sent);
  if (!pending) {
    if (incoming) {
      const arrived = entries.find((t) => t.id === incoming.id && t.sent);
      notify(arrived ? "Encrypted transfer received. Open it in Activity." : "The pairing closed.");
    }
    incoming = null;
    show("join");
    show("waiting", false);
  } else if (!incoming?.ready || incoming.id !== pending.id) {
    const peer = certificates[pending.sender];
    const digits = await compare(pending, peer);
    $("waitingName").textContent = "Paired with @" + peer.name;
    $("waitingDigits").textContent = digits;
    incoming = { id: pending.id, ready: true };
    show("join", false);
    show("waiting");
  }
}
async function view(t) {
  const packet = await api("open", { id: t.id });
  const item = await openPackage(me, t, packet, api);
  const contents = [node("p", "Verified sender @" + packet.cert.name + " · " + time(t.sent))];
  if (item.text !== undefined) {
    contents.push(
      node("pre", item.text),
      click("Copy message", async () => {
        await navigator.clipboard.writeText(item.text);
        $("detail").close();
        notify("Message copied.");
      }),
    );
  } else {
    const ext = item.name.split(".").pop().toLowerCase();
    const mime = new Map([
      ["jpg", "image/jpeg"],
      ["jpeg", "image/jpeg"],
      ["png", "image/png"],
      ["webp", "image/webp"],
      ["gif", "image/gif"],
      ["mp4", "video/mp4"],
      ["webm", "video/webm"],
    ]).get(ext);
    if (mime) {
      const media = node(mime.startsWith("video") ? "video" : "img");
      media.controls = true;
      media.alt = item.name;
      media.src = URL.createObjectURL(new Blob([item.bytes], { type: mime }));
      urls.push(media.src);
      contents.push(media);
    }
    contents.push(node("strong", item.name), download(item.name, item.bytes));
  }
  const status = node("p", "Signing receipt…");
  modal(item.bytes ? "Verified file" : "Verified message", ...contents, status);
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

function render() {
  const { entries, certificates } = snapshot;
  const list = document.createDocumentFragment();
  for (const t of entries) {
    const sent = t.sender === me.cert.id;
    if (filter !== "all" && (filter === "out") !== sent) continue;
    const peer = certificates[sent ? t.recipient : t.sender];
    const row = node("div"),
      meta = node("div");
    row.className = "row";
    const title = peer ? (sent ? "To @" : "From @") + peer.name : "Pairing invitation";
    meta.append(
      node("strong", title),
      node("small", (t.sent ? "Expires " : "Pair by ") + time(t.expires)),
    );
    row.append(meta);
    if (!t.sent) {
      if (outgoing?.id === t.id || incoming?.id === t.id)
        row.append(node("small", peer ? "Awaiting approval" : "Waiting for recipient"));
      else
        row.append(
          click(
            "Cancel invitation",
            async () => {
              await api("cancel", { id: t.id });
              await refresh();
            },
            "secondary",
          ),
        );
    } else if (!sent) {
      row.append(
        click(t.received ? "Open again" : "Open & verify", () => view(t), t.received ? "secondary" : ""),
      );
    } else if (t.receipt) {
      const b = click("Check signed receipt", () => receiptDetails(t, peer), "secondary");
      row.append(b);
    } else {
      const badge = node("span", "Awaiting receipt");
      badge.className = "badge";
      row.append(badge);
    }
    list.append(row);
  }
  if (!list.childNodes.length) {
    const empty = node("p", "No transfers here yet. Encrypted packages stay available for 24 hours.");
    empty.className = "empty";
    list.append(empty);
  }
  $("history").replaceChildren(list);
}
for (const b of $("filters").children)
  b.onclick = () => {
    filter = b.dataset.filter;
    pressed("filters", "filter", filter);
    if (snapshot) render();
  };
let refreshVersion = 0;
async function refresh() {
  const version = ++refreshVersion;
  const state = await api("list");
  if (version !== refreshVersion) return;
  const changed = JSON.stringify(state) !== JSON.stringify(snapshot);
  snapshot = state;
  await updatePairing(state);
  if (changed) render();
}
setInterval(async () => {
  if (!me || document.hidden || polling || working) return;
  polling = true;
  try {
    await refresh();
  } catch (e) {
    fail(e);
  } finally {
    polling = false;
  }
}, 3000);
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
