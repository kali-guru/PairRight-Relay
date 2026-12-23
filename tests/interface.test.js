// Translation coverage and QR round trips without a browser.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ne } from "../relay/static/ne.js";
import { cleanCode, pairingLink, readPairing } from "../relay/static/pairing.js";
import encodeQR from "../relay/static/vendor/qr.js";
import decodeQR from "../relay/static/vendor/qr-decode.js";
import { visibleStrings } from "./strings.js";

const slots = (text) => (text.match(/\{\w+\}/g) || []).sort();

test("every visible English string has a Nepali translation", () => {
  const strings = visibleStrings();
  assert(strings.length > 350);
  assert.deepEqual(
    strings.filter((text) => !(text in ne)),
    [],
  );
});
test("translations keep every value and are written in Devanagari", () => {
  for (const [english, nepali] of Object.entries(ne)) {
    assert.deepEqual(slots(nepali), slots(english), english);
    assert.match(nepali, /[\u0900-\u097f]/, english);
  }
});
test("no unused translations are left behind", () => {
  const strings = new Set(visibleStrings());
  assert.deepEqual(
    Object.keys(ne).filter((text) => !strings.has(text) && text !== "Revoked."),
    [],
  );
});

const code = "ABCDEFGH2345",
  mark = "0123456789abcdef".repeat(2);
test("a pairing link survives a QR code", () => {
  const link = pairingLink("https://share.example.org", code, mark);
  const rows = encodeQR(link, "raw", { ecc: "medium", border: 3 });
  const scale = 4,
    size = rows.length * scale,
    data = new Uint8ClampedArray(size * size * 4).fill(255);
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++)
      if (rows[Math.floor(y / scale)][Math.floor(x / scale)])
        data.fill(0, (y * size + x) * 4, (y * size + x) * 4 + 3);
  assert.deepEqual(readPairing(decodeQR({ width: size, height: size, data })), { code, from: mark });
});
test("pairing input accepts typed codes and rejects anything else", () => {
  assert.equal(cleanCode("abcd-efgh 2345"), code);
  assert.deepEqual(readPairing("abcd efgh 2345"), { code });
  for (const value of [
    "",
    "ABCDEFGH234",
    "ABCDEFGH234O",
    "https://share.example.org/",
    `https://share.example.org/#pair=${code}`,
    `https://share.example.org/#pair=${code}&from=short`,
    `https://share.example.org/#pair=<script>&from=${mark}`,
  ])
    assert.equal(readPairing(value), null, value);
});
