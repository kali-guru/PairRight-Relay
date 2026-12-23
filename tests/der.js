// A tiny DER writer. It issues test certificates without using the reader under test.
const subtle = globalThis.crypto.subtle;
const bytes = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
function tlv(tag, ...parts) {
  const body = bytes(...parts);
  const n = body.length;
  const length = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
  return bytes([tag, ...length], body);
}
function integer(hexadecimal) {
  let raw = Buffer.from(hexadecimal.padStart(hexadecimal.length + (hexadecimal.length % 2), "0"), "hex");
  while (raw.length > 1 && raw[0] === 0) raw = raw.subarray(1);
  return tlv(2, raw[0] & 128 ? bytes([0], raw) : raw);
}
const seq = (...parts) => tlv(0x30, ...parts);
const oid = (value) => tlv(6, Buffer.from(value, "hex"));
const name = (value) => seq(tlv(0x31, seq(oid("550403"), tlv(0x0c, Buffer.from(value)))));
const time = (stamp) =>
  tlv(0x17, Buffer.from(new Date(stamp * 1000).toISOString().replace(/[-:T]|\.\d+/g, "").slice(2)));
const extension = (id, value, critical = false) =>
  seq(oid(id), ...(critical ? [tlv(1, [255])] : []), tlv(4, value));

export async function issue(ca, record, wrap, options = {}) {
  const algorithm = seq(oid("2a8648ce3d040302"));
  const subject = options.subject ?? record.name;
  const uri = options.uri ?? "urn:pairright:account:" + record.name;
  const usage = options.usage ?? (wrap ? 0x20 : 0xc0);
  const tbs = seq(
    tlv(0xa0, tlv(2, [2])),
    integer((wrap ? "01" : "") + record.id),
    algorithm,
    name("PairRight Relay Authority"),
    seq(time(record.start), time(record.end)),
    name(subject),
    Buffer.from(wrap ? record.wrap : record.sign, "base64"),
    tlv(
      0xa3,
      seq(
        extension("551d13", seq(...(options.ca ? [tlv(1, [255])] : [])), true),
        extension("551d0f", tlv(3, [usage === 0x20 ? 5 : 6, usage]), true),
        extension("551d11", seq(tlv(0x86, Buffer.from(uri)))),
        ...(options.critical ? [extension("2a0304", tlv(5), true)] : []),
      ),
    ),
  );
  const signature = Buffer.from(
    await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ca.privateKey, tbs),
  ).toString("hex");
  const der = seq(integer(signature.slice(0, 64)), integer(signature.slice(64)));
  return seq(tbs, algorithm, tlv(3, [0], der)).toString("base64");
}
export async function issuePair(ca, record) {
  return { x509_sign: await issue(ca, record, false), x509_wrap: await issue(ca, record, true) };
}
