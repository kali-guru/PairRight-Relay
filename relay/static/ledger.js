// Local records for one account: known keys, verification results and the backup date.
// They stay in this browser and never go to the relay.
import { identityMark } from "./crypto.js";

const LIMIT = 30;
const now = () => Math.floor(Date.now() / 1000);
const place = (name) => "pairright.v1.ledger." + name;

function load(name) {
  try {
    const saved = JSON.parse(localStorage.getItem(place(name)));
    if (saved?.contacts && Array.isArray(saved.activity)) return saved;
  } catch {}
  return { contacts: {}, activity: [], backup: null };
}
function change(name, edit) {
  const ledger = load(name);
  edit(ledger);
  localStorage.setItem(place(name), JSON.stringify(ledger));
}

export const contacts = (me) =>
  Object.entries(load(me.name).contacts).sort(([a], [b]) => a.localeCompare(b));
export const activity = (me) => load(me.name).activity;
export const backupDate = (me) => load(me.name).backup;

export function record(me, ok, key, values) {
  change(me.name, (ledger) => {
    ledger.activity = [{ at: now(), ok, key, values }, ...ledger.activity].slice(0, LIMIT);
  });
}
// A backup only counts for the keys it contains.
export function backupSaved(me) {
  change(me.name, (ledger) => (ledger.backup = { at: now(), id: me.cert.id }));
}

// Has this name used these exact keys with us before?
export async function recognize(me, cert) {
  const known = load(me.name).contacts[cert.name];
  if (!known) return { state: "new" };
  const same = known.mark === (await identityMark(me.root, cert));
  return { ...known, state: same ? "same" : "changed" };
}

// Only a comparison of digits replaces keys that we already know.
export async function remember(me, cert, compared) {
  const known = await recognize(me, cert);
  if (known.state === "changed" && !compared) return;
  const mark = await identityMark(me.root, cert);
  const stamp = now();
  change(me.name, (ledger) => {
    ledger.contacts[cert.name] = {
      mark,
      since: known.state === "same" ? known.since : stamp,
      compared: compared ? stamp : known.state === "same" ? known.compared : null,
    };
  });
}
export function forget(me, name) {
  change(me.name, (ledger) => delete ledger.contacts[name]);
}
