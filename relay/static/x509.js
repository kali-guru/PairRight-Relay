// A strict reader for the X.509 v3 certificates and CRLs this relay issues.
// It accepts only the fields PairRight uses and rejects unknown critical extensions.
const subtle = globalThis.crypto.subtle;
const curve = { name: "ECDSA", namedCurve: "P-256" };
const ecdsa = { name: "ECDSA", hash: "SHA-256" };
const NAMESPACE = "urn:pairright:account:";
const OID = {
  ecdsa: "2a8648ce3d040302",
  commonName: "550403",
  keyUsage: "551d0f",
  basic: "551d13",
  san: "551d11",
  reason: "551d15",
};
// Informational extensions that may appear and never change a decision here.
const KNOWN = new Set([OID.keyUsage, OID.basic, OID.san]);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const base64 = (bytes) => btoa(String.fromCharCode(...bytes));

function need(condition, message = "Unexpected certificate structure.") {
  if (!condition) throw new Error(message);
}

export function bytesFrom(value) {
  need(typeof value === "string" && value.length < 8192, "Invalid certificate encoding.");
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

export function toPem(value, label = "CERTIFICATE") {
  return `-----BEGIN ${label}-----\n${value.match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;
}

export function fromPem(text) {
  const blocks = [
    ...text.matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/g),
  ];
  need(blocks.length > 0 && blocks.length <= 5, "Select a PEM certificate.");
  return blocks.map((block) => block[1].replace(/\s/g, ""));
}

// One definite-length DER element at a time. `all` keeps the header for signatures.
function element(bytes, at = 0) {
  need(at + 2 <= bytes.length);
  const tag = bytes[at];
  let length = bytes[at + 1],
    start = at + 2;
  if (length & 128) {
    const count = length & 127;
    need(count >= 1 && count <= 3 && start + count <= bytes.length);
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start++];
    need(length >= (count === 1 ? 128 : 256 ** (count - 1)));
  }
  const end = start + length;
  need(end <= bytes.length);
  return { tag, end, body: bytes.subarray(start, end), all: bytes.subarray(at, end) };
}
function children(node) {
  const items = [];
  for (let at = 0; at < node.body.length; ) {
    const item = element(node.body, at);
    items.push(item);
    at = item.end;
  }
  return items;
}
function typed(node, tag) {
  need(node?.tag === tag);
  return node;
}
function whole(bytes) {
  const node = element(bytes);
  need(node.end === bytes.length, "Unexpected trailing certificate data.");
  return node;
}

const ascii = (node) => String.fromCharCode(...node.body);
function when(node) {
  const value = ascii(node);
  const match = /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(value);
  need(match && ((node.tag === 0x17 && value.length === 13) || (node.tag === 0x18 && value.length === 15)));
  let year = Number(match[1]);
  if (node.tag === 0x17) year += year < 50 ? 2000 : 1900;
  const [month, day, hour, minute, second] = match.slice(2).map(Number);
  return Date.UTC(year, month - 1, day, hour, minute, second) / 1000;
}
function serial(node) {
  typed(node, 2);
  need(node.body.length > 0 && node.body.length <= 20 && !(node.body[0] & 128));
  return hex(node.body).replace(/^(00)+(?=..)/, "");
}
function commonName(name) {
  const sets = children(typed(name, 0x30));
  need(sets.length === 1);
  const [type, value] = children(typed(children(typed(sets[0], 0x31))[0], 0x30));
  need(hex(type.body) === OID.commonName && (value.tag === 0x0c || value.tag === 0x13));
  return new TextDecoder("utf-8", { fatal: true }).decode(value.body);
}
function algorithm(node) {
  const [oid, ...parameters] = children(typed(node, 0x30));
  need(hex(typed(oid, 6).body) === OID.ecdsa && !parameters.length, "Unsupported signature algorithm.");
}

async function verified(rootSpki, signed, sigNode) {
  typed(sigNode, 3);
  need(sigNode.body[0] === 0);
  const values = children(typed(whole(sigNode.body.subarray(1)), 0x30));
  need(values.length === 2);
  const signature = new Uint8Array(64);
  values.forEach((value, i) => {
    let number = typed(value, 2).body;
    if (number[0] === 0) number = number.subarray(1);
    need(number.length > 0 && number.length <= 32);
    signature.set(number, 32 * (i + 1) - number.length);
  });
  const key = await subtle.importKey("spki", bytesFrom(rootSpki), curve, false, ["verify"]);
  need(await subtle.verify(ecdsa, key, signature, signed), "Invalid certificate signature.");
}

function extensions(node) {
  const found = {};
  for (const extension of children(typed(children(node)[0], 0x30))) {
    const parts = children(typed(extension, 0x30));
    const oid = hex(typed(parts[0], 6).body);
    const critical = parts.length === 3 && typed(parts[1], 1).body[0] === 0xff;
    need(!(oid in found), "Duplicate certificate extension.");
    need(!critical || KNOWN.has(oid), "Unknown critical certificate extension.");
    found[oid] = whole(typed(parts.at(-1), 4).body);
  }
  return found;
}

export async function readCertificate(rootSpki, der) {
  const outer = children(typed(whole(der), 0x30));
  need(outer.length === 3);
  const [tbs, alg, signature] = outer;
  algorithm(alg);
  await verified(rootSpki, tbs.all, signature);
  const fields = children(typed(tbs, 0x30));
  need(fields.length === 8 && fields[0].tag === 0xa0 && children(fields[0])[0].body[0] === 2);
  algorithm(fields[2]);
  const [start, end] = children(typed(fields[4], 0x30));
  const found = extensions(typed(fields[7], 0xa3));
  const basic = found[OID.basic] ? children(typed(found[OID.basic], 0x30)) : [];
  const usage = typed(found[OID.keyUsage], 3).body;
  const names = found[OID.san] ? children(typed(found[OID.san], 0x30)) : [];
  return {
    serial: serial(fields[1]),
    issuer: commonName(fields[3]),
    subject: commonName(fields[5]),
    start: when(start),
    end: when(end),
    spki: base64(fields[6].all),
    ca: basic[0]?.tag === 1 && basic[0].body[0] === 0xff,
    // Bits 0 to 6 in RFC 5280 order.
    usage: Array.from({ length: 7 }, (_, bit) => !!(usage[1] & (128 >> bit))),
    uris: names.filter((name) => name.tag === 0x86).map(ascii),
  };
}

export async function readAuthority(rootSpki, der) {
  const cert = await readCertificate(rootSpki, der);
  need(
    cert.ca && cert.usage[5] && cert.usage[6] && cert.spki === rootSpki && cert.issuer === cert.subject,
    "The authority certificate does not match the relay key.",
  );
  return cert;
}

// The same names, keys, validity and serial must appear in both representations.
export async function checkPair(rootSpki, record) {
  need(record.x509_sign && record.x509_wrap, "The X.509 certificates are missing.");
  const [signing, wrapping] = await Promise.all(
    [record.x509_sign, record.x509_wrap].map((value) => readCertificate(rootSpki, bytesFrom(value))),
  );
  for (const [cert, spki, id] of [
    [signing, record.sign, BigInt("0x" + record.id)],
    [wrapping, record.wrap, BigInt("0x" + record.id) + (1n << 128n)],
  ]) {
    need(
      !cert.ca &&
        cert.subject === record.name &&
        cert.uris.length === 1 &&
        cert.uris[0] === NAMESPACE + record.name &&
        cert.spki === spki &&
        BigInt("0x" + cert.serial) === id &&
        cert.start === record.start &&
        cert.end === record.end,
      "The X.509 certificate does not match this account.",
    );
  }
  need(signing.usage[0] && !signing.usage[2] && !signing.usage[5], "Unexpected signing key usage.");
  need(wrapping.usage[2] && !wrapping.usage[0] && !wrapping.usage[5], "Unexpected encryption key usage.");
  return { signing, wrapping };
}

export const serialOf = (id, wrap = false) => {
  const text = (BigInt("0x" + id) + (wrap ? 1n << 128n : 0n)).toString(16);
  return text.length % 2 ? "0" + text : text;
};

// The account id behind either certificate of a pair, for a live status check.
export function accountId(cert) {
  const value = BigInt("0x" + cert.serial) & ((1n << 128n) - 1n);
  return value.toString(16).padStart(32, "0");
}

export async function readRevocations(rootSpki, der, now = Date.now() / 1000) {
  const outer = children(typed(whole(der), 0x30));
  need(outer.length === 3);
  const [tbs, alg, signature] = outer;
  algorithm(alg);
  await verified(rootSpki, tbs.all, signature);
  const fields = children(typed(tbs, 0x30));
  need(fields[0].tag === 2 && fields[0].body[0] === 1);
  const [updated, next] = [when(fields[3]), when(fields[4])];
  need(updated <= now + 300 && now < next, "The revocation list is out of date. Check your clock.");
  const revoked = new Set();
  if (fields[5]?.tag === 0x30)
    for (const entry of children(fields[5])) revoked.add(serial(children(typed(entry, 0x30))[0]));
  return { updated, next, revoked };
}
