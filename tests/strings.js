// Every English string a person can see, gathered from the page, scripts and server.
import { readFileSync } from "node:fs";

const read = (path) => readFileSync(new URL("../relay/" + path, import.meta.url), "utf8");
const tidy = (text) => text.replace(/\s+/g, " ").trim();
const NAMES = new Set(["PairRight", "PairRight Relay", "river_01", "XXXX XXXX XXXX", "XXXXX-XXXXX-XXXXX-XXXXX", "That name", "Signature verification failed"]);

function pageStrings() {
  const html = read("templates/index.html")
    .replace(/[^]*<body>/, "")
    .replace(/<svg class="sprites"[^]*?<\/svg>/, "")
    .replace(/<noscript>[^]*?<\/noscript>/g, "")
    .replace(/<button[^>]* lang="[^"]*"[^>]*>[^<]*<\/button>/g, "");
  const texts = html.split(/<[^>]*>/).map(tidy);
  const attributes = [...html.matchAll(/\b(?:placeholder|aria-label|title|alt)="([^"]*)"/g)].map((m) => m[1]);
  return [...texts, ...attributes].filter((text) => /\p{L}/u.test(text));
}
function scriptStrings() {
  const found = [];
  for (const file of ["app", "crypto", "files", "ledger", "pairing", "security", "x509"]) {
    const code = read(`static/${file}.js`).replace(/^\s*\/\/.*$/gm, "");
    for (const [, text] of code.matchAll(/\bt\(\s*"((?:[^"\\]|\\.)*)"/g)) found.push(text);
    // Sentences passed to say(), errors, records and checks.
    for (const [, text] of code.matchAll(/"((?:[A-Z{@1])(?:[^"\\]|\\.)*)"/g))
      if (/^(?:[A-Z][a-z]*|\{|@\{|1 |X\.509)[^]* [^]*$/.test(text) || /^(Send|Receive|Security|Hidden|Connection)$/.test(text))
        found.push(text);
  }
  return found;
}
function serverStrings() {
  const code = ["api.py", "limits.py", "pki.py", "__init__.py"]
    .map(read)
    .join("\n")
    .replace(/"""[^]*?"""/g, "");
  // Startup errors and templated field names are for operators and developers.
  return [...code.matchAll(/(f?)"([A-Z][^"\n]* [^"\n]*\.)"/g)]
    .filter(([, template, text]) => !template && !/PAIRRIGHT_|root key|Root key|authority\.$/.test(text))
    .map(([, , text]) => text);
}

export function visibleStrings() {
  const all = new Set([...pageStrings(), ...scriptStrings(), ...serverStrings()]);
  return [...all].filter((text) => !NAMES.has(text));
}
