// Live checks for the Security page. Each one repeats a real verification step.
import { fingerprint, hash, trust } from "./crypto.js";
import { backupDate } from "./ledger.js";
import { bytesFrom, readAuthority, readRevocations, serialOf } from "./x509.js";
import { day, t } from "./i18n.js";

const groups = (value) => value.toUpperCase().match(/.{1,4}/g).join(" ");
const pass = (detail, more) => ({ state: "pass", detail, ...more });
const warn = (detail, more) => ({ state: "warn", detail, ...more });
const info = (detail, more) => ({ state: "info", detail, ...more });

export async function revocations(root) {
  const response = await fetch("/pki/authority.crl", { cache: "no-store" });
  if (!response.ok) throw new Error("The revocation list is unavailable.");
  return readRevocations(root, new Uint8Array(await response.arrayBuffer()));
}

export const CHECKS = [
  {
    group: "Relay",
    title: "Connection",
    async run() {
      if (location.protocol === "https:") return pass(t("This page uses HTTPS."));
      return info(t("This is a local address on your own computer."));
    },
  },
  {
    group: "Relay",
    title: "Relay authority",
    async run({ me, api }) {
      const { root } = await api("root");
      if (root !== me.root)
        throw new Error("The relay authority has changed. Check the root fingerprint before continuing.");
      return pass(t("It matches the authority that your keys are bound to."), {
        label: t("Show fingerprint"),
        code: groups(await fingerprint(root)),
      });
    },
  },
  {
    group: "Relay",
    title: "Authority certificate",
    async run({ me, api }) {
      const { authority } = await api("root");
      const cert = await readAuthority(me.root, bytesFrom(authority));
      if (cert.end < Date.now() / 1000) throw new Error("The authority certificate has expired.");
      return pass(t("X.509 signature, key and CA limits are valid until {date}.", { date: day(cert.end) }));
    },
  },
  {
    group: "Relay",
    title: "Revocation list",
    async run({ me }) {
      const { revoked } = await revocations(me.root);
      if (revoked.has(serialOf(me.cert.id)))
        throw new Error("Your certificate is on the revocation list.");
      return pass(
        t("Signed and current. {count} certificates are listed. Yours is not.", { count: revoked.size }),
      );
    },
  },
  {
    group: "Identity",
    title: "Your certificates",
    async run({ me, api }) {
      await trust(me.root, me.cert, me.cert.id, api);
      return pass(
        t("The account record, both X.509 certificates and a fresh status reply all agree."),
        { label: t("Show key fingerprint"), code: groups(await fingerprint(me.sign)) },
      );
    },
  },
  {
    group: "Identity",
    title: "Certificate expiry",
    async run({ me }) {
      const days = Math.floor((me.cert.end - Date.now() / 1000) / 86400);
      const values = { days, date: day(me.cert.end) };
      return days < 14
        ? warn(t("Expires in {days} days, on {date}. Rotate your keys from your profile.", values))
        : pass(t("Valid for {days} more days, until {date}.", values));
    },
  },
  {
    group: "Identity",
    title: "Key backup",
    async run({ me }) {
      const saved = backupDate(me);
      if (saved?.id === me.cert.id)
        return pass(t("You saved a backup of these keys on {date}.", { date: day(saved.at) }));
      return warn(t("No backup of these keys was saved from this browser. Save one from your profile."));
    },
  },
  {
    group: "Client",
    title: "App files",
    async run() {
      const response = await fetch("/client-manifest.json", { cache: "no-store" });
      if (!response.ok) throw new Error("The client manifest is unavailable.");
      const text = await response.arrayBuffer();
      const manifest = JSON.parse(new TextDecoder().decode(text));
      const files = Object.entries(manifest.files);
      const results = await Promise.all(
        files.map(async ([path, expected]) => {
          const file = await fetch(path, { cache: "no-store" });
          return (file.ok && (await hash(await file.arrayBuffer())) === expected) || path;
        }),
      );
      const changed = results.filter((result) => result !== true);
      if (changed.length) throw new Error("Some app files differ from the client manifest.");
      return pass(
        t(
          "All {count} files match the manifest for version {version}. A dishonest relay could fake this check, so compare the digest with the signed release.",
          { count: files.length, version: manifest.version },
        ),
        { label: t("Show client digest"), code: groups(await hash(text)) },
      );
    },
  },
  {
    group: "Client",
    title: "Checked copy on this device",
    async run() {
      if (navigator.serviceWorker?.controller)
        return pass(t("This page runs from files that were checked when they were installed."));
      return info(t("This visit loaded files from the relay. The next one uses a checked copy."));
    },
  },
];

export function overall(results) {
  if (results.some((result) => result.state === "fail")) return "fail";
  return results.some((result) => result.state === "warn") ? "warn" : "pass";
}
