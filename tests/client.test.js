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
  unpackContent,
} from "../relay/static/crypto.js";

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
  ["movie.mp4", MAX],
  ["document.pdf", 4096],
]) {
  test("round trip arbitrary file bytes for " + name, async () => {
    const bytes = Buffer.alloc(size, 42);
    const file = new File([bytes], name);
    const p = { ...t, ...(await seal(alice, t, bob.cert, file, api)), cert: alice.cert };
    assert(!JSON.stringify(p).includes(name));
    const output = await openPackage(bob, p, p, api);
    assert.equal(output.name, name);
    assert.deepEqual(Buffer.from(output.bytes), bytes);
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
  assert.equal(Buffer.from(opened.files[0].bytes).toString(), "hello");
  assert.deepEqual([...opened.files[1].bytes], [0, 127, 255]);
  await verifyReceipt(alice, { ...p, receipt: opened.receipt }, bob.cert, api);
});
test("size, number and empty-file limits are checked before reading files", () => {
  const file = { name: "a", size: 1 };
  assert.throws(() => fileHeader(Array(11).fill(file)));
  assert.throws(() => fileHeader([{ ...file, size: MAX }, file]));
  assert.throws(() => fileHeader([{ ...file, size: 0 }]));
  assert.throws(() => fileHeader([{ ...file, name: "a".repeat(2050) }]));
});
test("bundle parser rejects missing bytes, trailing bytes and unsafe sizes", () => {
  for (const size of [0, -1, 1.5, "1", 1, 3, Number.MAX_SAFE_INTEGER]) {
    assert.throws(() =>
      unpackContent(
        {
          type: "files",
          files: [
            { name: "a", size: 1 },
            { name: "b", size },
          ],
        },
        new Uint8Array(3),
      ),
    );
  }
});
