// The same ES module runs in the browser. Use an ephemeral test CA for fixtures.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  generate,
  unlock,
  trust,
  seal,
  openPackage,
  verifyReceipt,
  MAX,
  fileHeader,
  CHUNK,
  TAG,
  pack,
  layout,
  sealParts,
  pairingDigits,
  identityMark,
} from "../relay/static/crypto.js";
import { hashBlob } from "../relay/static/sha256.js";
import { accountId, checkPair, fromPem, readAuthority, readRevocations, toPem } from "../relay/static/x509.js";
import { issue, issuePair } from "./der.js";

const curve = { name: "ECDSA", namedCurve: "P-256" };
const ca = await crypto.subtle.generateKey(curve, true, ["sign", "verify"]);
const b64 = (b) => Buffer.from(b).toString("base64");
const root = b64(await crypto.subtle.exportKey("spki", ca.publicKey));
const password = "testing only key phrase";
async function sign(...parts) {
  const bytes = Buffer.from(JSON.stringify(["pairright/1", ...parts]));
  return b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ca.privateKey, bytes));
}
async function api(route, { id, nonce }) {
  assert.equal(route, "status");
  return { proof: await sign("active", id, nonce) };
}
async function user(name) {
  const vault = await generate(name, root, password);
  const keys = await unlock(vault, root, password);
  const id = crypto.randomUUID().replaceAll("-", ""),
    start = Math.floor(Date.now() / 1000) - 1,
    end = start + 300;
  const cert = {
    name,
    id,
    sign: keys.sign,
    wrap: keys.wrap,
    start,
    end,
    state: "active",
    proof: await sign("identity", id, name, start, end, keys.sign, keys.wrap),
  };
  Object.assign(cert, await issuePair(ca, cert));
  return { ...keys, cert, vault };
}
const [alice, bob] = await Promise.all([user("alice"), user("bob")]);
const t = { id: "1".repeat(32), sender: alice.cert.id, recipient: bob.cert.id };
const packet = { ...t, ...(await seal(alice, t, bob.cert, "Hello Bob!", api)), cert: alice.cert };
const alter = (str) => (str[0] === "A" ? "B" : "A") + str.slice(1);

test("valid message, signature and recipient receipt", async () => {
  const { text, receipt } = await openPackage(bob, packet, packet, api);
  assert.equal(text, "Hello Bob!");
  await verifyReceipt(alice, { ...packet, receipt }, bob.cert, api);
  await assert.rejects(
    verifyReceipt(alice, { ...packet, receipt: alter(receipt) }, bob.cert, api),
    /signature/,
  );
});
test("a different RSA private key cannot open the same package", async () => {
  await assert.rejects(openPackage({ ...bob, wrapping: alice.wrapping }, packet, packet, api), {
    name: "OperationError",
  });
});
test("expired, revoked or relabelled certificates fail", async () => {
  const { id, name, start, sign: spki, wrap } = bob.cert;
  const end = start;
  const expired = { ...bob.cert, end, proof: await sign("identity", id, name, start, end, spki, wrap) };
  Object.assign(expired, await issuePair(ca, expired));
  await assert.rejects(trust(root, expired, id, api), /expired/);
  await assert.rejects(trust(root, { ...bob.cert, state: "revoked" }, id, api), /inactive/);
  await assert.rejects(trust(root, { ...bob.cert, name: "outsider" }, id, api), /signature/);
});
test("a stale certificate status response fails", async () => {
  const proof = await sign("active", bob.cert.id, "stale");
  await assert.rejects(
    trust(root, bob.cert, bob.cert.id, async () => ({ proof })),
    /signature/,
  );
});
test("wrong passphrase or changed authority cannot unlock a vault", async () => {
  await assert.rejects(unlock(bob.vault, root, "not the passphrase"), /Incorrect/);
  await assert.rejects(unlock(bob.vault, alter(root), password), /authority/);
});
for (const field of ["id", "signature", "ciphertext", "iv", "wrapped", "recipient"]) {
  test("modified " + field + " is rejected before releasing plaintext", async () => {
    await assert.rejects(openPackage(bob, packet, { ...packet, [field]: alter(packet[field]) }, api));
  });
}
for (const [name, size] of [
  ["image.png", 1024],
  ["movie.mp4", CHUNK - 100],
  ["document.pdf", 4096],
]) {
  test("round trip arbitrary file bytes for " + name, async () => {
    const bytes = Buffer.alloc(size, 42);
    const file = new File([bytes], name);
    const p = { ...t, ...(await seal(alice, t, bob.cert, file, api)), cert: alice.cert };
    assert(!JSON.stringify(p).includes(name));
    const output = await openPackage(bob, p, p, api);
    assert.equal(output.files[0].name, name);
    assert.deepEqual(Buffer.from(await output.files[0].blob.arrayBuffer()), bytes);
  });
}

test("a bundle binds order, names and file boundaries in one signed exchange", async () => {
  const files = [
    new File(["hello"], "letter.txt"),
    new File([new Uint8Array([0, 127, 255])], "sample.bin"),
  ];
  const p = { ...t, ...(await seal(alice, t, bob.cert, files, api)), cert: alice.cert };
  assert(!JSON.stringify(p).includes("letter.txt"));
  const opened = await openPackage(bob, p, p, api);
  assert.deepEqual(
    opened.files.map((f) => f.name),
    files.map((f) => f.name),
  );
  assert.equal(await opened.files[0].blob.text(), "hello");
  assert.deepEqual([...new Uint8Array(await opened.files[1].blob.arrayBuffer())], [0, 127, 255]);
  await verifyReceipt(alice, { ...p, receipt: opened.receipt }, bob.cert, api);
});
test("size, number and empty-file limits are checked before reading files", () => {
  const file = { name: "a", size: 1 };
  assert.throws(() => fileHeader(Array(11).fill(file)));
  assert.throws(() => fileHeader([{ ...file, size: MAX }, file]));
  assert.throws(() => fileHeader([{ ...file, size: 0 }]));
  assert.throws(() => fileHeader([{ ...file, name: "a".repeat(2050) }]));
  assert.throws(() => fileHeader([{ ...file, size: 100 }], 99), /larger/);
});
test("bundle parser rejects missing bytes, trailing bytes and unsafe sizes", () => {
  for (const size of [0, -1, 1.5, "1", 1, 3, Number.MAX_SAFE_INTEGER]) {
    assert.throws(() =>
      layout(
        {
          type: "files",
          files: [
            { name: "a", size: 1 },
            { name: "b", size },
          ],
        },
        3,
      ),
    );
  }
});

async function transferParts(item, change = (parts) => parts) {
  const stored = [];
  const upload = async (i, bytes) => {
    stored[i] = bytes;
    return hashBlob(new Blob([bytes]));
  };
  const plain = pack(item);
  const envelope = await sealParts(alice, t, bob.cert, plain, api, upload);
  const digests = await Promise.all(stored.map((part) => hashBlob(new Blob([part]))));
  const parts = { chunk: CHUNK, size: plain.size, digests };
  const sent = { ...t, ...envelope, cert: alice.cert, parts };
  return { sent, stored: change(stored), download: async (i) => stored[i] };
}
const large = new File([new Uint8Array(CHUNK * 2 + 77).fill(7)], "film.mp4");

test("a file larger than one part round trips and gets a receipt", async () => {
  const { sent, stored, download } = await transferParts([large, new File(["end"], "note.txt")]);
  assert.equal(stored.length, 3);
  assert.equal(stored[0].byteLength, CHUNK + TAG);
  const opened = await openPackage(bob, sent, sent, api, download);
  assert.equal(await hashBlob(opened.files[0].blob), await hashBlob(large));
  assert.equal(await opened.files[1].blob.text(), "end");
  await verifyReceipt(alice, { ...sent, receipt: opened.receipt }, bob.cert, api);
});
test("reordered, dropped, repeated or changed parts are rejected", async () => {
  const { sent, stored, download } = await transferParts(large);
  const open = (packet, get = download) => openPackage(bob, packet, packet, api, get);
  await assert.rejects(open(sent, async (i) => stored[[1, 0, 2][i]]), /changed/);
  await assert.rejects(open(sent, async () => stored[0]), /changed/);
  const [a, b, c] = sent.parts.digests;
  for (const digests of [[a, b], [b, a, c], [a, a, c], [a, b, c, c]])
    await assert.rejects(open({ ...sent, parts: { ...sent.parts, digests } }), /changed/);
  await assert.rejects(open({ ...sent, parts: { ...sent.parts, size: sent.parts.size - 1 } }), /changed/);
  await assert.rejects(open({ ...sent, signature: alter(sent.signature) }), /signature/);
});
test("a large transfer cannot be sent as one oversized package", async () => {
  await assert.rejects(seal(alice, t, bob.cert, large, api), /parts/);
});
test("streaming SHA-256 agrees with Web Crypto at block boundaries", async () => {
  for (const size of [0, 1, 55, 56, 63, 64, 65, 119, 128, 100003]) {
    const bytes = crypto.getRandomValues(new Uint8Array(Math.min(size, 65536)));
    const blob = new Blob([bytes, new Uint8Array(size - bytes.length)]);
    const expected = Buffer.from(await crypto.subtle.digest("SHA-256", await blob.arrayBuffer()));
    assert.equal(await hashBlob(blob), expected.toString("hex"));
  }
});

test("X.509 pairs must agree with the account record", async () => {
  await checkPair(root, bob.cert);
  await assert.rejects(checkPair(root, { ...bob.cert, x509_sign: undefined }), /missing/);
  await assert.rejects(checkPair(root, { ...bob.cert, x509_sign: alice.cert.x509_sign }), /match/);
  await assert.rejects(checkPair(root, { ...bob.cert, x509_sign: bob.cert.x509_wrap }), /match/);
  const outsider = await crypto.subtle.generateKey(curve, true, ["sign", "verify"]);
  await assert.rejects(
    checkPair(root, { ...bob.cert, ...(await issuePair(outsider, bob.cert)) }),
    /signature/,
  );
  // Live transfers never fall back to records without standard certificates.
  const { x509_sign, x509_wrap, ...older } = bob.cert;
  await assert.rejects(trust(root, older, older.id, api), /missing/);
  await trust(root, older, older.id, api, { imported: true });
  await assert.rejects(
    trust(root, { ...bob.cert, x509_wrap: alice.cert.x509_wrap }, bob.cert.id, api, { imported: true }),
    /match/,
  );
});
test("wrong key usage, CA flags, names and unknown critical extensions fail", async () => {
  for (const options of [
    { usage: 0x20 },
    { ca: true },
    { uri: "urn:pairright:account:alice" },
    { subject: "alice" },
    { critical: true },
  ]) {
    const x509_sign = await issue(ca, bob.cert, false, options);
    await assert.rejects(checkPair(root, { ...bob.cert, x509_sign }), JSON.stringify(options));
  }
  await assert.rejects(readAuthority(root, Buffer.from(bob.cert.x509_sign, "base64")), /authority/);
});
test("truncated or altered certificate bytes never pass", async () => {
  const der = Buffer.from(bob.cert.x509_sign, "base64");
  for (let i = 0; i < der.length - 1; i += 13) {
    const changed = Buffer.from(der);
    changed[i] ^= 1;
    await assert.rejects(checkPair(root, { ...bob.cert, x509_sign: changed.toString("base64") }));
    await assert.rejects(checkPair(root, { ...bob.cert, x509_sign: der.subarray(0, i + 1).toString("base64") }));
  }
});
test("PEM export keeps both certificates and the account serial", async () => {
  const { signing, wrapping } = await checkPair(root, bob.cert);
  assert.equal(accountId(signing), bob.cert.id);
  assert.equal(accountId(wrapping), bob.cert.id);
  const text = toPem(bob.cert.x509_sign) + toPem(bob.cert.x509_wrap);
  assert.deepEqual(fromPem(text), [bob.cert.x509_sign, bob.cert.x509_wrap]);
  assert.throws(() => fromPem("%PDF-1.4"), /PEM/);
});
test("revocation lists need a valid signature and a current date", async () => {
  await assert.rejects(readRevocations(root, Buffer.from(bob.cert.x509_sign, "base64")));
});
test("the pairing digits and QR mark change with either identity", async () => {
  const digits = await pairingDigits(t, alice.cert, bob.cert);
  assert.match(digits, /^\d{8}$/);
  assert.notEqual(digits, await pairingDigits(t, alice.cert, { ...bob.cert, sign: alice.cert.sign }));
  const mark = await identityMark(root, alice.cert);
  assert.match(mark, /^[0-9a-f]{32}$/);
  assert.notEqual(mark, await identityMark(root, { ...alice.cert, wrap: bob.cert.wrap }));
});
