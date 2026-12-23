// English text is the key. A missing translation falls back to readable English.
import { ne } from "./ne.js";

const catalogs = { en: {}, ne };
const ATTRIBUTES = ["placeholder", "aria-label", "title", "alt"];
const fixed = [];
const said = new Map();
let language = "en";

export const t = (key, values = {}) =>
  (catalogs[language][key] ?? key).replace(/\{(\w+)\}/g, (whole, name) => values[name] ?? whole);

// An error keeps its English key and values, so code can test it and people can read it.
export class Problem extends Error {
  constructor(key, values) {
    super(key);
    this.values = values;
  }
}

export const currentLanguage = () => language;

// Many browsers ship without Nepali date data, so spell these months out here.
const MONTHS =
  "जनवरी फेब्रुअरी मार्च अप्रिल मे जुन जुलाई अगस्ट सेप्टेम्बर अक्टोबर नोभेम्बर डिसेम्बर".split(" ");
export function day(stamp) {
  const date = new Date(stamp * 1000);
  if (language !== "ne") return date.toLocaleDateString(undefined, { dateStyle: "medium" });
  return `${date.getDate()} ${MONTHS[date.getMonth()]} ${date.getFullYear()}`;
}
export function time(stamp) {
  const date = new Date(stamp * 1000);
  if (language !== "ne")
    return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const clock = [date.getHours(), date.getMinutes()].map((n) => String(n).padStart(2, "0"));
  return `${day(stamp)}, ${clock.join(":")}`;
}

// Text that code sets on a fixed element. It follows later language changes.
export function say(id, key, values) {
  said.set(id, [key, values]);
  document.getElementById(id).textContent = t(key, values);
}

const tidy = (text) => text.replace(/\s+/g, " ").trim();
export function collect(root = document.body) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let text = walker.nextNode(); text; text = walker.nextNode()) {
    const key = tidy(text.data);
    if (key && !text.parentElement.closest("svg, script, noscript, [data-language]"))
      fixed.push([(value) => (text.data = value), key]);
  }
  for (const name of ATTRIBUTES)
    for (const element of root.querySelectorAll(`[${name}]`))
      fixed.push([(value) => element.setAttribute(name, value), element.getAttribute(name)]);
}

export function setLanguage(next) {
  language = next in catalogs ? next : "en";
  document.documentElement.lang = language;
  for (const [apply, key] of fixed) apply(t(key));
  for (const [id, [key, values]] of said) document.getElementById(id).textContent = t(key, values);
}

export function preferredLanguage() {
  const saved = localStorage.getItem("pairright.language");
  return saved || (navigator.languages?.some((tag) => /^ne\b/i.test(tag)) ? "ne" : "en");
}
