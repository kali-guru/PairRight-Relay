// Shared by the browser and the protocol tests. Secret keys and content stay local until sealed.
// The relay receives public metadata. Each signature has a separate purpose and fixed field order.
const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();
const text = new TextDecoder("utf-8", { fatal: true });
const curve = { name: "ECDSA", namedCurve: "P-256" };
const ecdsa = { name: "ECDSA", hash: "SHA-256" };
const oaep = { name: "RSA-OAEP", hash: "SHA-256" };
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const hex = (bytes) =>
  Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
function raw(str) {
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
const data = (...parts) => utf8.encode(JSON.stringify(["pairright/1", ...parts]));
const unpack = (bytes) => JSON.parse(text.decode(bytes));
export const MAX = 25 * 1024 ** 2;
export const username = /^[a-z][a-z0-9_]{2,23}$/;
export const hash = async (bytes) => hex(await subtle.digest("SHA-256", bytes));
export const fingerprint = (str) => hash(raw(str));

function check(condition, message) {
  if (!condition) throw new Error(message);
}

function b64(buffer) {
  const bytes = new Uint8Array(buffer);
  const blocks = [];
  for (let i = 0; i < bytes.length; i += 32768) {
    blocks.push(String.fromCharCode(...bytes.subarray(i, i + 32768)));
  }
  return btoa(blocks.join(""));
}

async function sign(key, bytes) {
  return b64(await subtle.sign(ecdsa, key, bytes));
}

async function verify(spki, message, signature) {
  const key = await subtle.importKey("spki", raw(spki), curve, false, ["verify"]);
  check(await subtle.verify(ecdsa, key, raw(signature), message), "Invalid digital signature.");
}

export async function trust(root, cert, expected, api) {
  check(
    cert && cert.id === expected && /^[a-f0-9]{32}$/.test(cert.id) && username.test(cert.name),
    "Certificate identity mismatch.",
  );
  await verify(
    root,
    data("identity", cert.id, cert.name, cert.start, cert.end, cert.sign, cert.wrap),
    cert.proof,
  );
  const now = Date.now() / 1000;
  check(
    cert.state === "active" && cert.start <= now && now < cert.end,
    "Certificate inactive or expired. Check your clock.",
  );
  // Require a fresh positive response for this viewer. Cached status cannot be replayed.
  const nonce = hex(random(16));
  const status = await api("status", { id: cert.id, nonce });
  await verify(root, data("active", cert.id, nonce), status.proof);
}

async function vaultKey(password, salt) {
  const key = await subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", salt, hash: "SHA-256", iterations: 600000 },
    key,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

const dump = async (kind, key) => b64(await subtle.exportKey(kind, key));

export async function generate(name, root, password) {
  check(username.test(name), "Use 3–24 lowercase letters, digits or underscores. Start with a letter.");
  check(password.length >= 12, "Use at least 12 characters.");
  const signing = await subtle.generateKey(curve, true, ["sign", "verify"]);
  const wrapping = await subtle.generateKey(
    { ...oaep, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["wrapKey", "unwrapKey"],
  );
  const keys = {
    sign: await dump("spki", signing.publicKey),
    wrap: await dump("spki", wrapping.publicKey),
    signing: await dump("pkcs8", signing.privateKey),
    wrapping: await dump("pkcs8", wrapping.privateKey),
  };
  const iv = random(12),
    salt = random(16);
  const algorithm = { name: "AES-GCM", iv, additionalData: data("vault", name, root) };
  const box = await subtle.encrypt(
    algorithm,
    await vaultKey(password, salt),
    utf8.encode(JSON.stringify(keys)),
  );
  return { version: 1, name, root, iv: b64(iv), salt: b64(salt), box: b64(box) };
}

export async function unlock(vault, root, password) {
  check(vault && vault.version === 1 && username.test(vault.name), "Select a PairRight key backup.");
  check(
    vault.root === root,
    "The relay authority has changed. Check the root fingerprint before continuing.",
  );
  try {
    const algorithm = {
      name: "AES-GCM",
      iv: raw(vault.iv),
      additionalData: data("vault", vault.name, root),
    };
    const bytes = await subtle.decrypt(
      algorithm,
      await vaultKey(password, raw(vault.salt)),
      raw(vault.box),
    );
    const keys = unpack(bytes);
    return {
      name: vault.name,
      root,
      sign: keys.sign,
      wrap: keys.wrap,
      signing: await subtle.importKey("pkcs8", raw(keys.signing), curve, false, ["sign"]),
      wrapping: await subtle.importKey("pkcs8", raw(keys.wrapping), oaep, false, ["unwrapKey"]),
    };
  } catch {
    throw new Error("Incorrect passphrase or damaged key backup.");
  }
}

export async function identify(api, action, previous, next) {
  const { root, name } = previous || next;
  const { nonce } = await api("challenge", { name });
  const message = data("account", root, action, name, nonce, next?.sign || "", next?.wrap || "");
  const payload = { action, name, nonce };
  if (previous) payload.proof = await sign(previous.signing, message);
  if (next)
    Object.assign(payload, {
      sign: next.sign,
      wrap: next.wrap,
      newProof: await sign(next.signing, message),
    });
  const { cert } = await api("identity", payload);
  if (action === "revoke") return;
  const current = next || previous;
  check(
    cert.name === name && current.sign === cert.sign && current.wrap === cert.wrap,
    "The relay returned different keys. Stop and check the account.",
  );
  await trust(root, cert, cert.id, (route, body) => api(route, { ...body, actor: cert.id }));
  return cert;
}

function header(t) {
  return [t.id, t.sender, t.recipient];
}
const evidence = (t) => data("package", ...header(t), t.iv, t.wrapped, t.digest);
const receipt = (t) => data("verified", ...header(t), t.digest);

export async function seal(me, t, recipient, item, api) {
  check(me.cert.id === t.sender && t.sender !== t.recipient, "Unexpected sender.");
  await trust(me.root, recipient, t.recipient, api);
  const isText = typeof item === "string";
  const bytes = isText ? utf8.encode(item) : new Uint8Array(await item.arrayBuffer());
  check(
    bytes.length && bytes.length <= (isText ? 64000 : MAX),
    "Choose non-empty content within the size limit.",
  );
  const meta = utf8.encode(
    JSON.stringify(isText ? { type: "text" } : { type: "file", name: item.name }),
  );
  check(meta.length <= 2048, "Shorten the file name.");
  const plain = new Uint8Array(4 + meta.length + bytes.length);
  new DataView(plain.buffer).setUint32(0, meta.length);
  plain.set(meta, 4);
  plain.set(bytes, 4 + meta.length);
  const wrapping = await subtle.importKey("spki", raw(recipient.wrap), oaep, false, ["wrapKey"]);
  check(wrapping.algorithm.modulusLength === 3072, "Invalid encryption certificate.");
  const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const wrapped = b64(await subtle.wrapKey("raw", key, wrapping, oaep));
  const iv = random(12);
  const encrypted = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: data("content", ...header(t)) },
    key,
    plain,
  );
  const envelope = {
    id: t.id,
    recipient: t.recipient,
    iv: b64(iv),
    wrapped,
    digest: await hash(encrypted),
  };
  envelope.signature = await sign(me.signing, evidence({ ...envelope, sender: t.sender }));
  return { ...envelope, ciphertext: b64(encrypted) };
}

export async function openPackage(me, expected, t, api) {
  check(
    t.id === expected.id &&
      t.sender === expected.sender &&
      t.recipient === me.cert.id &&
      t.digest === expected.digest &&
      expected.recipient === t.recipient,
    "Unexpected transfer.",
  );
  await trust(me.root, t.cert, t.sender, api);
  const encrypted = raw(t.ciphertext);
  check((await hash(encrypted)) === t.digest, "The encrypted content has changed.");
  await verify(t.cert.sign, evidence(t), t.signature);
  const key = await subtle.unwrapKey(
    "raw",
    raw(t.wrapped),
    me.wrapping,
    oaep,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const plain = await subtle.decrypt(
    { name: "AES-GCM", iv: raw(t.iv), additionalData: data("content", ...header(t)) },
    key,
    encrypted,
  );
  const length = new DataView(plain).getUint32(0);
  check(length <= 2048 && length + 4 < plain.byteLength, "Malformed content.");
  const meta = unpack(new Uint8Array(plain, 4, length));
  const bytes = new Uint8Array(plain, 4 + length);
  let result;
  if (meta.type === "text") {
    check(bytes.length <= 64000, "Message too long.");
    result = { text: text.decode(bytes) };
  } else {
    check(
      meta.type === "file" && typeof meta.name === "string" && meta.name && bytes.length <= MAX,
      "Invalid file metadata.",
    );
    result = { name: meta.name.replace(/[/\\\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "_"), bytes };
  }
  return { ...result, receipt: await sign(me.signing, receipt(t)) };
}

export async function verifyReceipt(me, t, peer, api) {
  check(t.sender === me.cert.id && t.receipt, "No receipt available.");
  await trust(me.root, peer, t.recipient, api);
  await verify(me.cert.sign, evidence(t), t.signature);
  await verify(peer.sign, receipt(t), t.receipt);
}
