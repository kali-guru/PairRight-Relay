import { fileViewer, sendPart, sendWithProgress, sizeLabel } from "./files.js";
import {
  generate,
  unlock,
  identify,
  trust,
  live,
  seal,
  sealParts,
  pack,
  CHUNK,
  pairingDigits,
  identityMark,
  openPackage,
  verifyReceipt,
  fingerprint,
  fileHeader,
} from "./crypto.js";
import {
  collect,
  currentLanguage,
  preferredLanguage,
  Problem,
  say,
  setLanguage,
  t,
  time,
  day,
} from "./i18n.js";
import * as ledger from "./ledger.js";
import { cleanCode, drawQR, pairingLink, readPairing, scanCamera, scanFile } from "./pairing.js";
import { offerInstall, startWorker } from "./pwa.js";
import { CHECKS, overall, revocations } from "./security.js";
import { accountId, bytesFrom, fromPem, readCertificate, toPem } from "./x509.js";

const $ = (id) => document.getElementById(id);
const PAGES = ["send", "receive", "history", "security"];
const PIN = "pairright.v1.authority";
let me,
  relay = { limits: { transfer: 25 * 1024 ** 2, files: 10 }, enrollment: "open" },
  mode,
  filter = "all",
  kind = "file",
  outgoing,
  incoming,
  linked,
  snapshot,
  checked,
  selected = [];
let urls = [],
  cleanups = [],
  polling = false,
  working = false;

function node(tag, string, className) {
  const n = document.createElement(tag);
  n.textContent = string || "";
  if (className) n.className = className;
  return n;
}
function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  svg.setAttribute("aria-hidden", "true");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}
function click(label, handler, style = "") {
  const b = node("button", label, style);
  b.type = "button";
  b.onclick = (event) => run(event, handler);
  return b;
}
function show(id, yes = true) {
  $(id).hidden = !yes;
}
let fading;
function notify(message, error = false) {
  const target = error && $("detail").open ? "dialogError" : error ? "error" : "note";
  for (const id of ["dialogError", "error", "note"]) show(id, false);
  clearTimeout(fading);
  $(target).textContent = message;
  show(target, !!message);
  if (message && target === "note") fading = setTimeout(() => show("note", false), 12000);
  if (message && target === "dialogError") $(target).scrollIntoView({ block: "nearest" });
}
const reason = (e) =>
  e instanceof DOMException
    ? t("The browser could not complete that operation. Check your keys and browser permissions.")
    : t(e.message, e.values);
const fail = (e) => notify(reason(e), true);
async function run(event, action) {
  event.preventDefault();
  if (working) return;
  working = true;
  refreshVersion++;
  const b = event.submitter || event.currentTarget;
  const label = b.textContent;
  b.disabled = true;
  const timer = setTimeout(() => {
    if (!b.children.length) b.textContent = t("Working…");
  }, 300);
  notify("");
  try {
    await action();
  } catch (e) {
    fail(e);
  } finally {
    clearTimeout(timer);
    if (b.textContent === t("Working…")) b.textContent = label;
    b.disabled = false;
    working = false;
  }
}
function on(id, action) {
  const el = $(id);
  el.addEventListener(el.tagName === "FORM" ? "submit" : "click", (e) => run(e, action));
}
async function request(route, payload) {
  const res = await fetch("/api/" + route, {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": "application/json", "X-PairRight": "1" },
    body: JSON.stringify({ actor: me?.cert.id, ...payload }),
  }).catch(() => {
    throw new Problem("The relay cannot be reached. Check your connection and try again.");
  });
  if (res.status === 401 && me) location.reload();
  if (res.ok) return res;
  const json = res.headers.get("content-type")?.includes("application/json");
  throw new Problem((json && (await res.json()).error) || "Relay unavailable. Try again later.");
}
const api = async (route, payload = {}) => (await request(route, payload)).json();

function modal(title, ...contents) {
  $("dialogTitle").textContent = title;
  $("content").replaceChildren(...contents);
  show("dialogError", false);
  if (!$("detail").open) $("detail").showModal();
}
$("close").onclick = () => $("detail").close();
$("detail").onclick = (e) => {
  if (e.target === $("detail")) $("detail").close();
};
$("detail").onclose = () => {
  for (const cleanup of cleanups) cleanup();
  $("content").replaceChildren();
  for (const url of urls) URL.revokeObjectURL(url);
  urls = [];
  cleanups = [];
};
function keepURL(content, mime) {
  const blob = content instanceof Blob ? content : new Blob([content]);
  const url = URL.createObjectURL(blob.slice(0, blob.size, mime));
  urls.push(url);
  return url;
}
function download(name, content, mime = "application/octet-stream") {
  const a = node("a", t("Download {name}", { name }), "download");
  a.download = name;
  a.href = keepURL(content, mime);
  return a;
}
const grouped = (value) =>
  value
    .toUpperCase()
    .match(/.{1,4}/g)
    .join(" ");
function showDigits(id, digits) {
  const [first, second] = grouped(digits).split(" ");
  $(id).replaceChildren(node("span", first), " ", node("span", second));
}

// One sliding highlight for every group of choices.
function pressed(id, key, value) {
  const buttons = [...$(id).children];
  $(id).style.setProperty("--n", buttons.length);
  buttons.forEach((button, i) => {
    const active = button.dataset[key] === value;
    button.setAttribute("aria-pressed", active);
    if (active) $(id).style.setProperty("--i", i);
  });
}
function choices(id, key, action) {
  for (const button of $(id).children)
    button.onclick = () => {
      if (!working) action(button.dataset[key]);
    };
}

/* Theme and language */
const system = matchMedia("(prefers-color-scheme: dark)");
function setTheme(theme) {
  const root = document.documentElement;
  if (theme === "system") delete root.dataset.theme;
  else root.dataset.theme = theme;
  pressed("themes", "theme", theme);
  const ground = getComputedStyle(root).getPropertyValue("--ground").trim();
  document.querySelector("meta[name=theme-color]").content = ground;
}
system.onchange = () => setTheme(document.documentElement.dataset.theme || "system");
choices("themes", "theme", (theme) => {
  localStorage.setItem("pairright.theme", theme);
  setTheme(theme);
});
choices("languages", "language", (language) => {
  localStorage.setItem("pairright.language", language);
  applyLanguage(language);
});
function applyLanguage(language) {
  setLanguage(language);
  pressed("languages", "language", currentLanguage());
  notify("");
  describeForm();
  showSelection();
  $("message").oninput();
  if (snapshot) {
    renderDiscovery();
    renderLists();
    renderPeerTrust();
  }
  if (me) {
    renderLedger();
    if (checked) renderVerdict();
    if (page === "security") checkSecurity().catch(fail);
  }
}

/* Sign in */
function saved(name, pending = false) {
  return "pairright.v1." + (pending ? "staged." : "active.") + name;
}
const load = (key) => JSON.parse(localStorage.getItem(key));
const store = (key, vault) => localStorage.setItem(key, JSON.stringify(vault));

function describeForm() {
  const restoring = mode === "restore",
    creating = mode === "create";
  say("formTitle", creating ? "Create your identity" : restoring ? "Restore your keys" : "Welcome back");
  say(
    "formIntro",
    creating
      ? "Your private keys stay in this browser. Save a backup after setup to use another device."
      : restoring
        ? "Select the encrypted backup you saved from your account. It will be unlocked locally."
        : "Unlock the keys saved on this browser with your passphrase.",
  );
  say(
    "submitAuth",
    creating ? "Create account" : restoring ? "Restore and unlock" : "Unlock account",
  );
  const { enrollment } = relay;
  const token = creating && enrollment === "token";
  show("tokenLabel", token);
  $("token").required = token;
  const note = creating && (enrollment === "approval" || enrollment === "closed");
  show("enrollNote", note);
  if (note)
    say(
      "enrollNote",
      enrollment === "approval"
        ? "The relay operator approves each new account. You will get a fingerprint to read to them."
        : "This relay is not accepting new accounts. Contact the operator.",
    );
}
function setMode(next) {
  mode = next;
  const restoring = mode === "restore",
    creating = mode === "create";
  pressed("modes", "mode", restoring ? "unlock" : mode);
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
  describeForm();
}
choices("modes", "mode", setMode);
$("restore").onclick = () => {
  if (!working) setMode("restore");
};
on("guide", () => {
  const steps = node("ol", "", "steps");
  steps.append(
    ...[
      t("Both people create an account and save an encrypted key backup."),
      t("The sender chooses files or a message. The recipient scans a code, types it or becomes visible."),
      t("Both screens show eight digits. Compare them on a call or in person, then the sender approves."),
      t("The recipient opens the transfer and their browser signs a receipt. Packages expire after 24 hours."),
    ].map((text) => node("li", text)),
  );
  modal(t("How it works"), steps);
});
on("authority", async () => {
  const { root } = await api("root");
  const pinned = localStorage.getItem(PIN);
  const contents = [
    node("p", t("Compare this SHA-256 fingerprint with the operator’s copy before creating an account.")),
    node("code", grouped(await fingerprint(root))),
  ];
  const link = node("a", t("Download the authority certificate (.crt)"));
  link.href = "/pki/authority.crt";
  link.download = "pairright-authority.crt";
  contents.push(link);
  if (pinned && pinned !== root)
    contents.push(
      node(
        "p",
        t("This is not the authority this browser trusted before. Continue only if the operator confirms it."),
      ),
      node("code", grouped(await fingerprint(pinned))),
      click(
        t("Trust this authority"),
        () => {
          localStorage.setItem(PIN, root);
          $("detail").close();
        },
        "danger",
      ),
    );
  modal(t("Relay fingerprint"), ...contents);
});

async function waitForApproval(keys) {
  $("login").reset();
  modal(
    t("Waiting for approval"),
    node(
      "p",
      t("Read this fingerprint to the relay operator over a trusted channel. After they approve it, unlock your account in this browser."),
    ),
    node("strong", "@" + keys.name),
    node("code", grouped(await fingerprint(keys.sign))),
  );
}

on("login", async () => {
  relay = await api("root");
  const { root } = relay;
  const pinned = localStorage.getItem(PIN);
  if (pinned && pinned !== root)
    throw new Problem(
      "This relay presents a different authority than before. Open Relay fingerprint and check it with the operator.",
    );
  const name = $("name").value,
    password = $("password").value;
  let vault, keys, cert;
  if (mode === "create") {
    if (password !== $("confirm").value) throw new Problem("The passphrases do not match.");
    if (load(saved(name))) throw new Problem("This browser already has keys for that name. Use Unlock.");
    vault = load(saved(name, true)) || (await generate(name, root, password));
    keys = await unlock(vault, root, password);
    // Stage before registration to preserve the key if the response is interrupted.
    store(saved(name, true), vault);
    try {
      cert = await identify(api, "create", null, keys, $("token").value);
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
  } else if (mode === "restore") {
    const backup = $("backup").files[0];
    if (!backup || backup.size > 16384) throw new Problem("Choose a PairRight backup.");
    vault = JSON.parse(await backup.text());
    keys = await unlock(vault, root, password);
    try {
      cert = await identify(api, "unlock", keys);
    } catch (e) {
      if (!e.message.includes("expired or not yet valid")) throw e;
      $("login").reset();
      return renewExpired(keys, vault);
    }
  } else {
    const stored = [load(saved(name, true)), load(saved(name))].filter(Boolean);
    if (!stored.length)
      throw new Problem(
        "No keys for that name in this browser. Restore your encrypted backup or use the original browser.",
      );
    for (const choice of stored) {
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
        if (choice === stored.at(-1)) throw e;
      }
    }
  }
  if (!cert) return waitForApproval(keys);
  localStorage.setItem(PIN, root);
  const created = mode === "create";
  enter(keys, vault, cert);
  if (created)
    notify(
      t("Account created. Open @{name} and save a key backup before leaving this browser.", {
        name: me.name,
      }),
    );
  await refresh();
});

function enter(keys, vault, cert) {
  store(saved(keys.name), vault);
  localStorage.removeItem(saved(keys.name, true));
  localStorage.setItem("pairright.last", keys.name);
  me = { ...keys, cert, vault };
  checked = null;
  $("login").reset();
  $("profile").textContent = "@" + me.name;
  show("entry", false);
  show("visitor", false);
  show("member");
  show("workspace");
  show("sections");
  say("allowance", "Up to {files} files, {size} in total", {
    files: relay.limits.files,
    size: sizeLabel(relay.limits.transfer).replace(".0", ""),
  });
  setStage("choose");
  go("send", false);
  followLink();
  if (cert.end - Date.now() / 1000 < 7 * 86400)
    notify(
      t("Your certificate expires soon. Save your files and rotate your keys from your profile."),
    );
  checkSecurity().catch(() => {});
}
async function lock() {
  try {
    await api("logout");
  } finally {
    location.reload();
  }
}
on("lock", lock);

/* Profile and keys */
function maintenance(keys, vault) {
  const options = node("details");
  const label = node("label", t("Re-enter your key passphrase"));
  const pass = node("input");
  pass.type = "password";
  pass.autocomplete = "current-password";
  pass.required = true;
  label.append(pass);
  const apply = async (action) => {
    const previous = await unlock(vault, keys.root, pass.value);
    const revoke = action === "revoke";
    const question = revoke
      ? t("Permanently disable this account?")
      : t("Replace both keys and retire your current certificate?");
    const effect = t("This clears all current invitations, transfers and receipts for this account.");
    if (!window.confirm(question + " " + effect)) return;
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
    notify(t("Certificate renewed. Save your new key backup from your profile now."));
    await refresh();
  };
  const actions = node("div", "", "actions");
  actions.append(
    click(t("Rotate keys"), () => apply("rotate"), "secondary"),
    click(t("Revoke account"), () => apply("revoke"), "danger"),
  );
  options.append(
    node("summary", t("Rotate or revoke keys")),
    node(
      "p",
      t("Save received files first. Rotation replaces both keys and requires a new backup. Revocation permanently disables the account. Both clear all active transfers, including receipts."),
    ),
    label,
    actions,
  );
  return options;
}
function renewExpired(keys, vault) {
  modal(
    t("Certificate expired"),
    node("p", t("You can renew for up to 30 days after expiry. Rotate your keys to continue.")),
    maintenance(keys, vault),
  );
}

// Accepts the relay record or standard PEM. Both end with the revocation list and a live reply.
async function inspect(content) {
  let cert;
  if (content.trimStart().startsWith("{")) {
    cert = JSON.parse(content);
    await trust(me.root, cert, cert.id, api, { imported: true });
  } else {
    const [first] = fromPem(content);
    const found = await readCertificate(me.root, bytesFrom(first));
    const now = Date.now() / 1000;
    if (found.ca || now < found.start || now >= found.end) throw new Problem("Not a current account.");
    if ((await revocations(me.root)).revoked.has(found.serial)) throw new Problem("Revoked.");
    cert = { name: found.subject, id: accountId(found), end: found.end };
    await live(me.root, cert.id, api);
  }
  return cert;
}
function certificateTools() {
  const panel = node("details");
  const input = node("input");
  input.type = "file";
  input.accept = ".json,.pem,.crt,.cer,application/json";
  input.setAttribute("aria-label", t("PairRight public certificate"));
  const result = node("p");
  result.setAttribute("role", "status");
  let attempt = 0;
  input.onchange = async () => {
    const version = ++attempt;
    result.textContent = t("Checking certificate…");
    const file = input.files[0];
    if (!file || file.size > 16384 || !/\.(json|pem|crt|cer)$/i.test(file.name)) {
      result.textContent = t(
        "Select a PairRight certificate as .json, .pem or .crt. A PDF is a document.",
      );
      return;
    }
    let text;
    try {
      const cert = await inspect(await file.text());
      text = t("Valid certificate for @{name} until {date}.", { name: cert.name, date: time(cert.end) });
      ledger.record(me, true, "Checked the public certificate of @{name}.", { name: cert.name });
    } catch {
      text = t("Could not verify this certificate. Check the file, issuing relay and connection.");
      ledger.record(me, false, "A certificate file could not be verified.");
    }
    if (version === attempt) result.textContent = text;
    renderLedger();
  };
  panel.append(
    node("summary", t("Verify a public certificate")),
    node(
      "p",
      t("Choose a certificate from this relay. The browser checks its signature, dates and current status."),
    ),
    input,
    result,
  );
  return panel;
}

on("profile", async () => {
  const { keys } = await api("key-history").catch(() => ({ keys: null }));
  const backup = download(me.name + ".pairright", JSON.stringify(me.vault));
  backup.textContent = t("Save encrypted key backup");
  backup.addEventListener("click", () => {
    ledger.backupSaved(me);
    checkSecurity().catch(() => {});
  });
  const cert = download(me.name + "-public.json", JSON.stringify(me.cert, null, 2), "application/json");
  cert.className = "publicLink";
  cert.textContent = t("Download public certificate (.json)");
  const chain = [me.cert.x509_sign, me.cert.x509_wrap, relay.authority].map((c) => toPem(c)).join("");
  const standard = download(me.name + "-x509.pem", chain, "application/x-pem-file");
  standard.className = "publicLink";
  standard.textContent = t("Download X.509 certificates (.pem)");
  const history = node("details");
  history.append(
    node("summary", keys ? t("Key history ({count})", { count: keys.length }) : t("Key history")),
  );
  if (!keys)
    history.append(node("p", t("Key history is unavailable. You can still save a local backup.")));
  const states = { active: t("active"), retired: t("retired"), revoked: t("revoked") };
  for (const k of keys || [])
    history.append(
      node("p", t("{state}, from {start} to {end}", { state: states[k.state], start: time(k.start), end: time(k.end) })),
      node("code", k.id),
    );
  modal(
    "@" + me.name,
    node("p", t("Certificate valid until {date}", { date: time(me.cert.end) })),
    node("strong", t("Signing key fingerprint")),
    node("code", grouped(await fingerprint(me.sign))),
    node(
      "p",
      t("Your keys stay in this browser. Keep your encrypted backup private and store your passphrase separately."),
    ),
    backup,
    cert,
    standard,
    certificateTools(),
    history,
    maintenance(me, me.vault),
  );
});

/* Send */
const STAGES = ["choose", "connect", "compare", "deliver"];
let stageTimer;
function setStage(stage, share = 0) {
  clearTimeout(stageTimer);
  const track = $("track");
  const index = stage === "done" ? 4 : STAGES.indexOf(stage);
  const at = stage === "deliver" ? 2 + share : Math.min(index, 3);
  track.dataset.stage = stage;
  track.style.setProperty("--at", at / 3);
  for (const step of track.querySelectorAll("[data-step]")) {
    const position = STAGES.indexOf(step.dataset.step);
    step.classList.toggle("done", position < index);
    if (position === index) step.setAttribute("aria-current", "step");
    else step.removeAttribute("aria-current");
  }
  if (stage === "done") stageTimer = setTimeout(() => setStage("choose"), 8000);
}
function selectKind(next) {
  kind = next;
  pressed("types", "kind", kind);
  show("drop", kind !== "text");
  show("writing", kind === "text");
  $("file").accept = kind === "media" ? "image/*,video/*,audio/*" : "";
  showSelection();
}
const countLabel = (count) => (count === 1 ? t("1 file") : t("{count} files", { count }));
function showSelection() {
  const total = selected.reduce((n, f) => n + f.size, 0);
  show("selection", !!selected.length && kind !== "text");
  $("total").textContent = t("{count} selected, {size}", {
    count: selected.length,
    size: sizeLabel(total),
  });
  say(
    "picked",
    selected.length
      ? "Add more files"
      : kind === "media"
        ? "Choose photos, video or audio"
        : "Choose files or drop them here",
  );
  $("fileList").replaceChildren(
    ...selected.map((file, i) => {
      const row = node("div", "", "fileRow");
      const fileName = node("span", file.name);
      fileName.title = file.name;
      const preview = click(
        t("Preview"),
        async () => {
          const viewer = await fileViewer({ name: file.name, blob: file }, 0, keepURL);
          modal(t("File preview"), node("p", t("This file is still on your device.")), viewer);
        },
        "quiet preview",
      );
      preview.setAttribute("aria-label", t("Preview {name}", { name: file.name }));
      const remove = click(
        "",
        () => {
          selected.splice(i, 1);
          showSelection();
        },
        "quiet remove",
      );
      remove.append(icon("fail"));
      remove.setAttribute("aria-label", t("Remove {name}", { name: file.name }));
      row.append(fileName, node("small", sizeLabel(file.size)), preview, remove);
      return row;
    }),
  );
}
function addFiles(files) {
  if (!files.length || working) return;
  try {
    const batch = [...selected, ...files];
    fileHeader(batch, relay.limits.transfer);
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
  ($("length").textContent = $("message").value.length.toLocaleString("en") + " / 16,000");
$("composer").onsubmit = (e) => e.preventDefault();
choices("types", "kind", selectKind);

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
  $("qr").replaceChildren();
  $("code").textContent = "";
  $("matched").checked = false;
  setStage("choose");
}
async function startTransfer(target) {
  const item = kind === "text" ? $("message").value : [...selected];
  if (!(typeof item === "string" ? item.trim() : item.length)) {
    (kind === "text" ? $("message") : $("file")).focus();
    throw new Problem("Choose files or write a message before picking a recipient.");
  }
  const info = target ? await api("request", { recipient: target.id }) : await api("invite");
  outgoing = { ...info, item, target };
  $("sending").textContent =
    kind === "text"
      ? t("Private message")
      : countLabel(item.length) + ", " + sizeLabel(fileHeader(item).total);
  if (Array.isArray(item)) $("sendingList").replaceChildren(...item.map((f) => node("p", f.name)));
  if (target) say("requestedName", "Request sent to @{name}", { name: target.name });
  else {
    $("code").textContent = grouped(info.code);
    const link = pairingLink(
      relay.origin || location.origin,
      info.code,
      await identityMark(me.root, me.cert),
    );
    $("qr").replaceChildren(drawQR(link, t("QR code with the pairing code")));
  }
  show("composer", false);
  show("summary");
  show("choose", false);
  show("pending");
  show("codeView", !target);
  show("requestView", !!target);
  show("approveView", false);
  setStage("connect");
  countdown();
  await refresh();
}
on("invite", () => startTransfer());
on("copy", async () => {
  await navigator.clipboard.writeText(outgoing.code);
  notify(t("Pairing code copied."));
});

/* Receive */
function followLink() {
  if (!linked) return;
  $("pair").value = grouped(linked.code);
  show("linked", !!linked.from);
  if (me) go("receive");
  else show("invited");
}
function readHash() {
  const found = readPairing(location.href);
  if (!found) return;
  linked = found;
  history.replaceState(null, "", location.pathname);
  followLink();
}
addEventListener("hashchange", readHash);
$("pair").oninput = () => {
  if (linked && cleanCode($("pair").value) !== linked.code) {
    linked = null;
    show("linked", false);
  }
};
on("scan", async () => {
  const video = node("video");
  video.muted = true;
  video.playsInline = true;
  const frame = node("div", "", "scanner");
  frame.append(video);
  const picture = node("input");
  picture.type = "file";
  picture.accept = "image/*";
  const label = node("label", t("Or choose a picture of the code"));
  label.append(picture);
  const found = (result) => {
    linked = result;
    $("detail").close();
    followLink();
    notify(t("Code scanned. Join the transfer to continue."));
  };
  picture.onchange = async () => {
    try {
      const result = await scanFile(picture.files[0]);
      if (!result) throw new Problem("No PairRight code was found in that picture.");
      found(result);
    } catch (e) {
      fail(e);
    }
  };
  modal(
    t("Scan QR code"),
    node("p", t("Point the camera at the code on the sender’s screen. Pictures stay on this device.")),
    frame,
    label,
  );
  let open = true;
  cleanups.push(() => (open = false));
  try {
    const stop = await scanCamera(video, found);
    if (open) cleanups.push(stop);
    else stop();
  } catch {
    frame.hidden = true;
    notify(t("No camera is available. Choose a picture of the code or type it instead."), true);
  }
});
on("join", async () => {
  const found = readPairing($("pair").value);
  if (!found) throw new Problem("Enter all 12 characters of the pairing code.");
  const expected = linked?.code === found.code ? linked.from : null;
  const result = await api("join", { code: found.code });
  incoming = { ...result, expected };
  linked = null;
  show("linked", false);
  $("join").reset();
  await refresh();
});
on("visibility", async () => {
  const { until } = await api("visibility", { enabled: !snapshot?.visible_until });
  await refresh();
  notify(
    until
      ? t("You are visible to signed-in users on this relay for up to five minutes.")
      : t("You are hidden. Pending requests were closed."),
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
  const plain = pack(item, relay.limits.transfer);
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
  if (packet.digest !== result.digest) throw new Problem("Relay returned an unexpected digest.");
}
on("approve", async () => {
  if (!$("matched").checked || !outgoing?.peer) throw new Problem("Compare the pairing digits first.");
  const { item, entry, peer } = outgoing;
  show("upload");
  $("progress").removeAttribute("value");
  $("progressText").textContent = t("Encrypting on your device…");
  $("matched").disabled = true;
  $("cancel").disabled = true;
  setStage("deliver");
  try {
    await deliver(entry, peer, item, (share) => {
      const percent = Math.floor(100 * share);
      $("progress").value = percent;
      setStage("deliver", share);
      $("progressText").textContent =
        percent === 100
          ? t("Confirming delivery…")
          : t("Uploading encrypted package, {percent}%", { percent });
    });
    await ledger.remember(me, peer, true);
    ledger.record(me, true, "Compared digits with @{name} and sent an encrypted package.", {
      name: peer.name,
    });
    renderLedger();
    resetComposer(true);
    setStage("done");
    notify(
      t("Encrypted and sent to @{name}. Check Sent history for their signed receipt.", {
        name: peer.name,
      }),
    );
    await refresh();
  } catch (e) {
    if (outgoing) setStage("compare");
    throw e;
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
  if (outgoing) $("expires").textContent = t("Expires in {time}", { time: remaining(outgoing.expires) });
  if (incoming?.expires)
    $("receiveExpires").textContent = t("Expires in {time}", { time: remaining(incoming.expires) });
  if (snapshot?.visible_until)
    $("visibilityState").textContent = t("Visible for {time}", { time: remaining(snapshot.visible_until) });
}
setInterval(countdown, 1000);

function renderDiscovery() {
  const { available, offers, visible_until, certificates } = snapshot;
  const people = $("people");
  const incomingOffers = offers.filter((o) => o.recipient === me.cert.id);
  $("receiverName").textContent = "@" + me.name;
  say("visibility", visible_until ? "Stop visibility" : "Make me visible");
  $("visibility").disabled = !!incoming;
  say(
    "audience",
    visible_until
      ? "People signed in to this relay can see your username. Accept only requests you expect."
      : incoming
        ? "You are paired. New requests are off until the transfer finishes."
        : "Let other users on this relay see your username and request a transfer for five minutes.",
  );
  $("receivePage").classList.toggle("visible", !!visible_until);
  if (!visible_until) say("visibilityState", "Hidden");
  countdown();
  show("requests", !!incomingOffers.length);
  $("offers").replaceChildren(
    ...incomingOffers.map((offer) => {
      const row = node("div", "", "row");
      const peer = certificates[offer.sender];
      const meta = node("div");
      meta.append(
        node("strong", t("@{name} wants to send you something", { name: peer.name })),
        node("small", t("Request expires {date}", { date: time(offer.expires) })),
      );
      row.append(
        meta,
        click(t("Decline"), () => cancelTransfer(offer.id), "secondary"),
        click(t("Accept"), async () => {
          await trust(me.root, peer, offer.sender, api);
          incoming = await api("accept", { id: offer.id });
          await refresh();
        }),
      );
      return row;
    }),
  );
  people.replaceChildren(
    ...available.map((peer) => {
      const b = click("", () => startTransfer(peer), "person");
      const avatar = node("span", peer.name[0], "avatar");
      avatar.setAttribute("aria-hidden", "true");
      b.append(avatar, node("strong", "@" + peer.name), node("small", t("Request")));
      b.setAttribute("aria-label", t("Request transfer to @{name}", { name: peer.name }));
      return b;
    }),
  );
  if (!available.length) {
    const hint = node("div", "", "noPeers");
    hint.append(
      node("strong", t("No one is visible yet")),
      node("p", t("Ask the recipient to open Receive and select Make me visible.")),
    );
    people.append(hint);
  }
}

// What this browser already knows about the keys on the other side.
function trustNote(name, known, scanned) {
  const changed = known.state === "changed";
  const note = node("div", "", "trust" + (changed ? " changed" : ""));
  const values = { name, date: day(known.compared || known.since) };
  let text;
  if (changed)
    text = t(
      "The keys for @{name} are different from the ones you saved on {date}. Ask them on a call whether they changed their keys before you continue.",
      values,
    );
  else if (scanned) text = t("The keys of @{name} match the QR code you scanned.", values);
  else if (known.compared) text = t("Same keys as when you compared digits with @{name} on {date}.", values);
  else if (known.state === "same") text = t("Same keys as your first transfer with @{name} on {date}.", values);
  else text = t("This is your first pairing with @{name} in this browser.", values);
  note.append(icon(changed ? "alert" : known.state === "new" && !scanned ? "info" : "shield"), node("span", text));
  return note;
}
function renderPeerTrust() {
  $("peerTrust").replaceChildren(
    ...(outgoing?.peer ? [trustNote(outgoing.peer.name, outgoing.known)] : []),
  );
  $("senderTrust").replaceChildren(
    ...(incoming?.ready ? [trustNote(incoming.peer.name, incoming.known, incoming.scanned)] : []),
  );
}
async function compare(entry, peer) {
  const sender = entry.sender === me.cert.id;
  await trust(me.root, peer, sender ? entry.recipient : entry.sender, api);
  const known = await ledger.recognize(me, peer);
  const digits = await (sender ? pairingDigits(entry, me.cert, peer) : pairingDigits(entry, peer, me.cert));
  return { digits, known };
}
async function updatePairing({ entries, certificates, offers }, version) {
  if (outgoing) {
    const entry = entries.find((e) => e.id === outgoing.id);
    const pending = offers.some((o) => o.id === outgoing.id);
    if (!pending && (!entry || entry.sent)) {
      resetComposer(!!entry?.sent);
      notify(
        entry?.sent
          ? t("This transfer has been sent.")
          : t("Pairing expired, declined or canceled. Your selection is still here."),
      );
    } else if (entry?.recipient && !outgoing.peer) {
      if (outgoing.target && outgoing.target.id !== entry.recipient)
        throw new Problem("Unexpected recipient. Cancel the transfer.");
      const peer = certificates[entry.recipient];
      const { digits, known } = await compare(entry, peer);
      if (version !== refreshVersion || outgoing?.id !== entry.id) return;
      Object.assign(outgoing, { peer, entry, known, expires: entry.expires });
      say("joinedName", "@{name} joined", { name: peer.name });
      showDigits("compare", digits);
      renderPeerTrust();
      $("matched").checked = false;
      $("approve").disabled = true;
      say("approve", "Approve and send to @{name}", { name: peer.name });
      show("codeView", false);
      show("requestView", false);
      show("approveView");
      setStage("compare");
      show("sendDot", page !== "send");
      if (page !== "send") notify(t("Your recipient is ready. Open Send to compare the pairing digits."));
    }
  }
  const paired = entries.find((e) => e.recipient === me.cert.id && !e.sent);
  if (!paired) {
    if (incoming) {
      const arrived = entries.some((e) => e.id === incoming.id && e.sent);
      notify(arrived ? t("Encrypted transfer received. Open it in Receive.") : t("The pairing closed."));
    }
    incoming = null;
    show("join");
    show("waiting", false);
  } else {
    if (!incoming?.ready || incoming.id !== paired.id) {
      const peer = certificates[paired.sender];
      const { digits, known } = await compare(paired, peer);
      const expected = incoming?.id === paired.id ? incoming.expected : null;
      if (expected && expected !== (await identityMark(me.root, peer))) {
        ledger.record(me, false, "The keys of @{name} did not match a scanned QR code.", { name: peer.name });
        await api("cancel", { id: paired.id });
        incoming = null;
        throw new Problem("The sender’s keys do not match the QR code. The pairing was canceled.");
      }
      if (version !== refreshVersion) return;
      say("waitingName", "Paired with @{name}", { name: peer.name });
      showDigits("waitingDigits", digits);
      incoming = { id: paired.id, peer, known, scanned: !!expected, ready: true };
      renderPeerTrust();
      show("join", false);
      show("waiting");
    }
    incoming.expires = paired.expires;
    say(
      "waitingHelp",
      paired.byte_size
        ? "Approved. The encrypted files are uploading now."
        : "Tell the sender these digits over a trusted call. Wait for their approval.",
    );
  }
}
async function fetchPart(id, position) {
  return (await request("fetch", { id, position })).arrayBuffer();
}
async function view(entry) {
  const packet = await api("open", { id: entry.id });
  const name = packet.cert.name;
  let item;
  if (packet.parts) {
    const bar = node("progress");
    modal(t("Opening transfer"), node("p", t("Downloading and checking each encrypted part…")), bar);
    packet.report = (done, total) => (bar.value = done / total);
  }
  try {
    item = await openPackage(me, entry, packet, api, async (position, total) => {
      const bytes = await fetchPart(entry.id, position);
      packet.report(position + 1, total);
      return bytes;
    });
  } catch (e) {
    ledger.record(me, false, "A package from @{name} could not be verified.", { name });
    renderLedger();
    throw e;
  }
  const known = await ledger.recognize(me, packet.cert);
  const contents = [
    node("p", t("Verified sender @{name}, sent {date}", { name, date: time(entry.sent) })),
    ...(known.state === "changed" ? [trustNote(name, known)] : []),
  ];
  let title;
  if (item.text !== undefined) {
    title = t("Verified message");
    contents.push(
      node("pre", item.text),
      click(t("Copy message"), async () => {
        await navigator.clipboard.writeText(item.text);
        $("detail").close();
        notify(t("Message copied."));
      }),
    );
  } else {
    const { files } = item;
    title =
      files.length === 1 ? t("Verified file") : t("{count} verified files", { count: files.length });
    const views = await Promise.all(
      files.map((file, index) => fileViewer(file, index, keepURL, download)),
    );
    contents.push(...views);
  }
  const status = node("p", t("Signing receipt…"));
  modal(title, ...contents, status);
  await ledger.remember(me, packet.cert, false);
  ledger.record(me, true, "Verified the signature and content of a package from @{name}.", { name });
  renderLedger();
  try {
    await api("receipt", { id: entry.id, receipt: item.receipt });
    status.textContent = t("Signed verification receipt sent.");
  } catch {
    status.textContent = t("Verified locally. Reopen to retry sending the receipt.");
  }
  await refresh();
}

async function receiptDetails(entry, peer) {
  try {
    await verifyReceipt(me, entry, peer, api);
  } catch (e) {
    ledger.record(me, false, "A receipt from @{name} could not be verified.", { name: peer.name });
    renderLedger();
    throw e;
  }
  ledger.record(me, true, "Verified a signed receipt from @{name}.", { name: peer.name });
  renderLedger();
  const signedCert = ({ name, id, sign, wrap, proof, start, end }) => ({
    name,
    id,
    sign,
    wrap,
    proof,
    start,
    end,
  });
  const { id, sender, recipient, iv, wrapped, digest, signature, receipt } = entry;
  const transfer = { id, sender, recipient, iv, wrapped, digest, signature, receipt };
  modal(
    t("Verified receipt"),
    node(
      "p",
      t("@{name} signed a confirmation for this encrypted package. This shows their device acknowledged verification.", { name: peer.name }),
    ),
    node("strong", t("Encrypted package SHA-256")),
    node("code", digest),
    node("p", t("Recorded by the relay on {date}", { date: time(entry.received) })),
    download(
      "receipt-" + id + ".json",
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

/* Security */
let checking = 0;
function renderCheck(row, title, { state, detail, label, code }) {
  const mark = node("span", "", "mark");
  mark.append(icon({ pass: "check", warn: "alert", fail: "fail" }[state] || "info"));
  row.dataset.state = state;
  row.replaceChildren(mark, node("strong", t(title)), node("p", detail));
  if (code) {
    const more = node("details");
    more.append(node("summary", label), node("code", code));
    row.append(more);
  }
}
async function checkSecurity() {
  const version = ++checking;
  $("verdict").dataset.state = "run";
  say("verdictTitle", "Checking…");
  $("verdictTime").textContent = "";
  $("verdictIcon").setAttribute("href", "#i-info");
  const places = { Relay: [], Identity: [], Client: [] };
  const context = { me, api };
  const results = CHECKS.map(async (check) => {
    const row = node("div", "", "check");
    places[check.group].push(row);
    renderCheck(row, check.title, { state: "run", detail: t("Checking…") });
    let result;
    try {
      result = await check.run(context);
    } catch (e) {
      result = { state: "fail", detail: reason(e) };
    }
    if (version === checking) renderCheck(row, check.title, result);
    return result;
  });
  for (const [group, rows] of Object.entries(places)) $("checks" + group).replaceChildren(...rows);
  const usage = api("usage").then(renderUsage, () => {});
  const all = await Promise.all(results);
  await usage;
  if (version !== checking) return;
  checked = { state: overall(all), at: Date.now() / 1000, results: all };
  renderVerdict();
}
function renderVerdict() {
  const { state, at, results } = checked;
  const count = results.filter((r) => r.state === state).length;
  $("verdict").dataset.state = state;
  $("verdictIcon").setAttribute("href", { pass: "#i-check", warn: "#i-alert", fail: "#i-fail" }[state]);
  if (state === "pass") say("verdictTitle", "Everything checks out");
  else if (state === "warn")
    say("verdictTitle", count === 1 ? "1 thing to take care of" : "{count} things to take care of", { count });
  else say("verdictTitle", count === 1 ? "1 check failed" : "{count} checks failed", { count });
  $("verdictTime").textContent = t("Checked {date}", { date: time(at) });
  show("alertDot", state !== "pass" && page !== "security");
}
function renderUsage({ used, account, transfer, full }) {
  const bar = node("progress");
  bar.max = account;
  bar.value = used;
  bar.setAttribute("aria-label", t("Storage you are using"));
  $("usage").replaceChildren(
    bar,
    node(
      "p",
      t("{used} of {account}. One transfer can be up to {transfer}.", {
        used: sizeLabel(used),
        account: sizeLabel(account).replace(".0", ""),
        transfer: sizeLabel(transfer).replace(".0", ""),
      }),
      "hint",
    ),
    ...(full ? [node("p", t("The relay is almost full. New transfers may be refused for now."), "hint")] : []),
  );
}
function renderLedger() {
  const known = ledger.contacts(me);
  $("contacts").replaceChildren(
    ...known.map(([name, contact]) => {
      const row = node("div", "", "contact");
      const avatar = node("span", name[0], "avatar");
      avatar.setAttribute("aria-hidden", "true");
      const meta = node("div");
      meta.append(
        node("strong", "@" + name),
        node(
          "small",
          contact.compared
            ? t("Digits compared on {date}", { date: day(contact.compared) })
            : t("First transfer on {date}", { date: day(contact.since) }),
        ),
      );
      const remove = click(
        t("Forget"),
        () => {
          ledger.forget(me, name);
          renderLedger();
        },
        "quiet",
      );
      remove.setAttribute("aria-label", t("Forget the keys of @{name}", { name }));
      row.append(avatar, meta, remove);
      return row;
    }),
  );
  if (!known.length)
    $("contacts").append(node("p", t("Nobody yet. Names appear here after your first transfer."), "empty"));
  const events = ledger.activity(me);
  $("activity").replaceChildren(
    ...events.slice(0, 10).map(({ at, ok, key, values }) => {
      const row = node("p", "", ok ? "" : "failed");
      const text = node("span", t(key, values));
      text.append(node("small", time(at)));
      row.append(icon(ok ? "check" : "alert"), text);
      return row;
    }),
  );
  if (!events.length)
    $("activity").append(
      node("p", t("Nothing yet. Opened packages and checked receipts appear here."), "empty"),
    );
}
on("recheck", checkSecurity);

/* Pages and history */
let page = "send";
function go(next, focus = true) {
  const direction = Math.sign(PAGES.indexOf(next) - PAGES.indexOf(page));
  $("workspace").style.setProperty("--turn", focus ? direction : 0);
  page = next;
  pressed("sections", "page", next);
  for (const name of PAGES) show(name + "Page", name === page);
  say(
    "pageTitle",
    { send: "Send", receive: "Receive", history: "Transfer history", security: "Security" }[next],
  );
  if (next === "send") show("sendDot", false);
  if (next === "security") {
    show("alertDot", false);
    renderLedger();
  }
  if (focus) {
    notify("");
    $("pageTitle").focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  }
  if (snapshot) renderLists();
}
choices("sections", "page", go);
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
choices("filters", "filter", (next) => {
  filter = next;
  pressed("filters", "filter", filter);
  if (snapshot) renderLists();
});

function transferRow(entry) {
  const sent = entry.sender === me.cert.id;
  const peer = snapshot.certificates[sent ? entry.recipient : entry.sender];
  const row = node("div", "", "row"),
    meta = node("div");
  const mark = node("span", "", "direction " + (sent ? "out" : "in"));
  mark.append(icon("in"));
  const label = peer
    ? sent
      ? t("To @{name}", { name: peer.name })
      : t("From @{name}", { name: peer.name })
    : t("Pairing invitation");
  meta.append(
    node("strong", label),
    node(
      "small",
      entry.sent
        ? t("{size} encrypted, expires {date}", { size: sizeLabel(entry.byte_size), date: time(entry.expires) })
        : t("Pair by {date}", { date: time(entry.expires) }),
    ),
  );
  row.append(mark, meta);
  if (!entry.sent) {
    const active = outgoing?.id === entry.id || incoming?.id === entry.id;
    if (!sent && snapshot.offers.some((offer) => offer.id === entry.id))
      row.append(click(t("View request"), () => go("receive"), "secondary"));
    else if (active)
      row.append(click(t("View pairing"), () => go(sent ? "send" : "receive"), "secondary"));
    else row.append(click(t("Cancel invitation"), () => cancelTransfer(entry.id), "secondary"));
  } else if (!sent) {
    if (!entry.received) meta.firstChild.append(node("span", t("New")));
    row.append(
      click(
        entry.received ? t("Open again") : t("Open and verify"),
        () => view(entry),
        entry.received ? "secondary" : "",
      ),
    );
  } else if (entry.receipt) {
    row.append(click(t("Check signed receipt"), () => receiptDetails(entry, peer), "secondary"));
  } else {
    row.append(node("span", t("Awaiting receipt"), "badge"));
  }
  return row;
}
function list(id, rows, empty) {
  const fragment = document.createDocumentFragment();
  for (const row of rows) fragment.append(transferRow(row));
  if (!rows.length) fragment.append(node("p", empty, "empty"));
  $(id).replaceChildren(fragment);
}
function renderLists() {
  const { entries, certificates, offers } = snapshot;
  const received = entries.filter((e) => e.sent && e.recipient === me.cert.id);
  const count =
    received.filter((e) => !e.received).length + offers.filter((o) => o.recipient === me.cert.id).length;
  $("count").textContent = String(count);
  show("count", count > 0);
  if (page === "send") {
    list(
      "recent",
      entries.filter((e) => e.sent && e.sender === me.cert.id).slice(0, 3),
      t("No transfers sent in the last 24 hours."),
    );
  } else if (page === "receive") {
    list("inbox", received, t("No files or messages received in the last 24 hours."));
  } else if (page === "history") {
    const query = $("search").value.trim().toLowerCase().replace(/^@/, "");
    const rows = [...offers, ...entries]
      .sort((a, b) => (b.sent || b.created) - (a.sent || a.created))
      .filter((e) => {
        const sent = e.sender === me.cert.id;
        const name = certificates[sent ? e.recipient : e.sender]?.name || "";
        return (filter === "all" || (filter === "out") === sent) && name.includes(query);
      });
    list("history", rows, query ? t("No transfers match that username.") : t("No transfers in this view."));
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
    state.offers.some((o) => o.recipient === me.cert.id && !prior?.offers.some((old) => old.id === o.id))
  ) {
    notify(t("New transfer request. Open Receive to accept or decline."));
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

/* Start */
async function start() {
  collect();
  let previous;
  try {
    previous = localStorage.getItem("pairright.last");
    setTheme(localStorage.getItem("pairright.theme") || "system");
    applyLanguage(preferredLanguage());
  } catch {
    notify(t("Allow site storage so the browser can save your encrypted keys."), true);
  }
  pressed("types", "kind", kind);
  pressed("filters", "filter", filter);
  setMode(previous ? "unlock" : "create");
  if (previous) $("name").value = previous;
  readHash();
  offerInstall($("install"));
  if (!globalThis.isSecureContext || !crypto.subtle) {
    $("submitAuth").disabled = true;
    notify(t("Open this app over HTTPS or on localhost to enable browser encryption."), true);
    return;
  }
  startWorker((accept) => {
    show("update");
    $("applyUpdate").onclick = accept;
  }).catch(() => {});
  try {
    relay = await api("root");
    describeForm();
    const pinned = localStorage.getItem(PIN);
    if (pinned && pinned !== relay.root)
      throw new Problem(
        "This relay presents a different authority than before. Open Relay fingerprint and check it with the operator.",
      );
  } catch (e) {
    fail(e);
  }
}
start();
