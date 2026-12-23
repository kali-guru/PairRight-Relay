// Shared by the browser and the protocol tests. Secret keys and content stay local until sealed.
// The relay receives public metadata. Each signature has a separate purpose and fixed field order.
import { checkPair } from "./x509.js";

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
export const CHUNK = 4 * 1024 ** 2;
export const TAG = 16;
// The protocol ceiling. Each relay sets its own lower limit.
export const MAX = 1024 ** 3;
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

// Check the relay record, its X.509 pair and a fresh signed status. Only a record
// that a person saved from an older version may lack the standard certificates.
export async function trust(root, cert, expected, api, { imported = false } = {}) {
  check(
    cert && cert.id === expected && /^[a-f0-9]{32}$/.test(cert.id) && username.test(cert.name),
    "Certificate identity mismatch.",
  );
  await verify(
    root,
    data("identity", cert.id, cert.name, cert.start, cert.end, cert.sign, cert.wrap),
    cert.proof,
  );
  if (!imported || cert.x509_sign) await checkPair(root, cert);
  const now = Date.now() / 1000;
  check(
    cert.state === "active" && cert.start <= now && now < cert.end,
    "Certificate inactive or expired. Check your clock.",
  );
  await live(root, cert.id, api);
}

// Require a fresh positive response for this viewer. Cached status cannot be replayed.
export async function live(root, id, api) {
  const nonce = hex(random(16));
  const status = await api("status", { id, nonce });
  await verify(root, data("active", id, nonce), status.proof);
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

// Recover the relay's enrollment secret with the new RSA key and authenticate the
// account message with it. The secret never leaves Web Crypto.
async function possession(keys, wrapped, message) {
  const secret = await subtle.unwrapKey(
    "raw",
    raw(wrapped),
    keys.wrapping,
    oaep,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return b64(await subtle.sign("HMAC", secret, message));
}

export async function identify(api, action, previous, next, token) {
  const { root, name } = previous || next;
  const { nonce, wrapped } = await api("challenge", next ? { name, wrap: next.wrap } : { name });
  const message = data("account", root, action, name, nonce, next?.sign || "", next?.wrap || "");
  const payload = { action, name, nonce };
  if (token) payload.token = token;
  if (previous) payload.proof = await sign(previous.signing, message);
  if (next)
    Object.assign(payload, {
      sign: next.sign,
      wrap: next.wrap,
      newProof: await sign(next.signing, message),
      wrapProof: await possession(next, wrapped, message),
    });
  const { cert, pending } = await api("identity", payload);
  if (action === "revoke") return;
  if (pending) return null;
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

export const MAX_FILES = 10;

// Keep the original single-file wire format. Multi-file metadata and lengths
// stay inside the authenticated ciphertext along with the concatenated bytes.
export function fileHeader(files, limit = MAX) {
  check(files.length > 0 && files.length <= MAX_FILES, "Choose 1 to 10 files.");
  const total = files.reduce((n, f) => n + f.size, 0);
  check(
    files.every((f) => f.size > 0 && f.name),
    "Choose non-empty files.",
  );
  check(total <= limit, "These files are larger than this relay allows.");
  const meta =
    files.length === 1
      ? { type: "file", name: files[0].name }
      : { type: "files", files: files.map(({ name, size }) => ({ name, size })) };
  const encoded = utf8.encode(JSON.stringify(meta));
  check(encoded.length <= 2048, "Shorten the file names or send fewer files.");
  return { encoded, total };
}

// Text, or files behind lazy Blob slices. Large files are read one part at a time.
export function pack(item, limit) {
  if (typeof item === "string") {
    const message = utf8.encode(item);
    check(
      message.length > 0 && message.length <= 64000,
      "Choose a non-empty message within the size limit.",
    );
    return withLength(utf8.encode(JSON.stringify({ type: "text" })), [message]);
  }
  const files = Array.isArray(item) ? item : [item];
  return withLength(fileHeader(files, limit).encoded, files);
}
function withLength(meta, contents) {
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, meta.length);
  return new Blob([length, meta, ...contents]);
}

function safeName(name) {
  check(typeof name === "string" && name.length > 0, "Invalid file metadata.");
  return name.replace(/[/\\\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "_");
}

// Decide every file boundary before releasing any of the content.
export function layout(meta, total) {
  if (meta?.type === "file") {
    check(total > 0 && total <= MAX, "Invalid file size.");
    return [{ name: safeName(meta.name), start: 0, end: total }];
  }
  check(
    meta?.type === "files" &&
      Array.isArray(meta.files) &&
      meta.files.length >= 2 &&
      meta.files.length <= MAX_FILES &&
      total <= MAX,
    "Invalid file list.",
  );
  let offset = 0;
  const files = meta.files.map((entry) => {
    const size = entry?.size;
    check(Number.isSafeInteger(size) && size > 0 && size <= total - offset, "Invalid file size.");
    const file = { name: safeName(entry.name), start: offset, end: offset + size };
    offset += size;
    return file;
  });
  check(offset === total, "Unexpected trailing file data.");
  return files;
}

export async function unpackBlob(plain) {
  const length = new DataView(await plain.slice(0, 4).arrayBuffer()).getUint32(0);
  check(length <= 2048 && length + 4 < plain.size, "Malformed content.");
  const meta = unpack(await plain.slice(4, 4 + length).arrayBuffer());
  const content = plain.slice(4 + length);
  if (meta?.type === "text") {
    check(content.size <= 64000, "Message too long.");
    return { text: text.decode(await content.arrayBuffer()) };
  }
  return {
    files: layout(meta, content.size).map(({ name, start, end }) => ({
      name,
      blob: content.slice(start, end),
    })),
  };
}

async function contentKey(me, t, recipient, api) {
  check(me.cert.id === t.sender && t.sender !== t.recipient, "Unexpected sender.");
  await trust(me.root, recipient, t.recipient, api);
  const wrapping = await subtle.importKey("spki", raw(recipient.wrap), oaep, false, ["wrapKey"]);
  check(wrapping.algorithm.modulusLength === 3072, "Invalid encryption certificate.");
  const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  return { key, wrapped: b64(await subtle.wrapKey("raw", key, wrapping, oaep)) };
}

export async function seal(me, t, recipient, item, api) {
  const plain = item instanceof Blob && !(item instanceof File) ? item : pack(item);
  check(plain.size <= CHUNK, "Send this content in parts.");
  const { key, wrapped } = await contentKey(me, t, recipient, api);
  const iv = random(12);
  const encrypted = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: data("content", ...header(t)) },
    key,
    await readSlice(plain, 0, plain.size),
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

async function readSlice(blob, start, end) {
  try {
    const bytes = await blob.slice(start, end).arrayBuffer();
    check(bytes.byteLength === end - start, "File changed. Select it again.");
    return bytes;
  } catch {
    throw new Error("File changed. Select it again.");
  }
}

// One fresh key encrypts one transfer. The counter gives every part its own IV, and the
// additional data binds position and count, so parts cannot move, repeat or go missing.
function partCipher(t, iv, position, count) {
  const unique = iv.slice();
  new DataView(unique.buffer).setUint32(8, position);
  return {
    name: "AES-GCM",
    iv: unique,
    additionalData: data("part", ...header(t), position, count),
  };
}
const partsDigest = (size, digests) => hash(data("parts", CHUNK, size, digests));

export async function sealParts(me, t, recipient, plain, api, upload) {
  const { key, wrapped } = await contentKey(me, t, recipient, api);
  const iv = random(12);
  iv.fill(0, 8);
  const count = Math.ceil(plain.size / CHUNK);
  const digests = [];
  for (let i = 0; i < count; i++) {
    const bytes = await readSlice(plain, i * CHUNK, Math.min(plain.size, (i + 1) * CHUNK));
    const encrypted = await subtle.encrypt(partCipher(t, iv, i, count), key, bytes);
    const digest = await hash(encrypted);
    check((await upload(i, encrypted, count)) === digest, "Relay returned an unexpected digest.");
    digests.push(digest);
  }
  const envelope = {
    id: t.id,
    recipient: t.recipient,
    iv: b64(iv),
    wrapped,
    digest: await partsDigest(plain.size, digests),
  };
  envelope.signature = await sign(me.signing, evidence({ ...envelope, sender: t.sender }));
  return envelope;
}

function openKey(me, t) {
  return subtle.unwrapKey("raw", raw(t.wrapped), me.wrapping, oaep, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
}

async function openParts(me, t, download) {
  const { chunk, size, digests } = t.parts;
  check(
    chunk === CHUNK &&
      Number.isSafeInteger(size) &&
      size > 5 &&
      size <= MAX + 4096 &&
      Array.isArray(digests) &&
      digests.length === Math.ceil(size / CHUNK) &&
      digests.every((d) => /^[0-9a-f]{64}$/.test(d)) &&
      (await partsDigest(size, digests)) === t.digest,
    "The encrypted content has changed.",
  );
  await verify(t.cert.sign, evidence(t), t.signature);
  const key = await openKey(me, t);
  const iv = raw(t.iv);
  check(iv.length === 12, "Malformed content.");
  const pieces = [];
  for (let i = 0; i < digests.length; i++) {
    const encrypted = await download(i, digests.length);
    check((await hash(encrypted)) === digests[i], "The encrypted content has changed.");
    const plain = await subtle.decrypt(partCipher(t, iv, i, digests.length), key, encrypted);
    pieces.push(new Blob([plain]));
  }
  const plain = new Blob(pieces);
  check(plain.size === size, "Malformed content.");
  return plain;
}

export async function openPackage(me, expected, t, api, download) {
  check(
    t.id === expected.id &&
      t.sender === expected.sender &&
      t.recipient === me.cert.id &&
      t.digest === expected.digest &&
      expected.recipient === t.recipient,
    "Unexpected transfer.",
  );
  await trust(me.root, t.cert, t.sender, api);
  let plain;
  if (t.parts) plain = await openParts(me, t, download);
  else {
    const encrypted = raw(t.ciphertext);
    check((await hash(encrypted)) === t.digest, "The encrypted content has changed.");
    await verify(t.cert.sign, evidence(t), t.signature);
    const algorithm = { name: "AES-GCM", iv: raw(t.iv), additionalData: data("content", ...header(t)) };
    plain = new Blob([await subtle.decrypt(algorithm, await openKey(me, t), encrypted)]);
  }
  return { ...(await unpackBlob(plain)), receipt: await sign(me.signing, receipt(t)) };
}

export async function verifyReceipt(me, t, peer, api) {
  check(t.sender === me.cert.id && t.receipt, "No receipt available.");
  await trust(me.root, peer, t.recipient, api);
  await verify(me.cert.sign, evidence(t), t.signature);
  await verify(peer.sign, receipt(t), t.receipt);
}

// Eight digits for people to compare. Both devices derive them from the same keys.
export async function pairingDigits(entry, sender, recipient) {
  const digest = await hash(
    data("compare", entry.id, ...[sender, recipient].map((c) => [c.id, c.sign, c.wrap])),
  );
  return String(parseInt(digest.slice(0, 12), 16) % 100000000).padStart(8, "0");
}

// A short commitment to the inviting account. A QR code carries it between two screens.
export async function identityMark(root, cert) {
  return (await hash(data("mark", root, cert.id, cert.sign, cert.wrap))).slice(0, 32);
}
