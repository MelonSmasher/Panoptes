// Makes every text in the answers of a source hostile: it turns around whatever comes after it, and says which
// field it's from. Texts are left as they are if the server makes them itself, and a device has no part in it.

/** A right-to-left override, the name of a field, and the end of that. */
const mark = /\u202e([^\u202c]*)\u202c/g;

/**
 * Fields with texts of the server's own. Only put one here if nobody else can decide what it says: no device, no
 * eye, and nobody who types it in. When in doubt, show it with Untrusted or visible() instead. That never hurts.
 */
const ownFields = [
  /^filters\[\]\./, // the registry of filters
  /\.(filter|filters\[\])$/, // the name of one
  /\.transport$/, // tcp or udp
  /\.method$/, // how an eye collects something
  /\.neighbors\[\]\.protocol$/i, // lldp or cdp
  /\.(gateway|gateways\[\])\.protocol$/i, // vrrp, hsrp or glbp, from an enum
  /^vulnerabilityData\.sources\[\]\.name$/, // nvd, kev and epss
  /^events\.(types\[\]|events\[\]\.type)$/,
  /^changes\.entries\[\]\.action$/,
  /(^|\.)([a-zA-Z]*I|i)ds?(\[\])?$/, // our IDs
  /^map\.links\[\]\.[ab]\.node$/, // another one
  /\.(service|services\[\])\.key$/, // what the index calls a service
  /\.screenshot\.url$/, // our own address, with an ID in it
];

/** The words that the pages know, such as the values of an enum. */
const ownWords = new Set<string>();
const types = import.meta.glob<string>("../pages/*/data/{types,source,network,occupancy,vulnerabilities}.ts", { eager: true, query: "?raw", import: "default" });
for (const text of Object.values(types)) {
  for (const [, word] of text.matchAll(/"([\w.-]+)"/g)) ownWords.add(word!);
}

/** Addresses, networks, MAC addresses and days. The server only passes on real ones. A version isn't one of them. */
const address = /^(\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f]*:[\da-f:.]*)(\/\d+)?$|^\d{4}-\d\d-\d\d$/i;

function spoil(value: unknown, field: string): unknown {
  if (typeof value === "string") {
    const own = value === "" || value.includes("\u202e") || address.test(value) || ownWords.has(value) || ownFields.some((f) => f.test(field));
    return own ? value : `${value}\u202e${field}\u202c`;
  }
  if (Array.isArray(value)) return value.map((v) => spoil(v, `${field}[]`));
  if (value instanceof Map) return new Map([...value].map(([k, v]) => [k, spoil(v, `${field}{}`)]));
  if (isPlain(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, spoil(v, `${field}.${k}`)]));
  return value;
}

/** Takes the marks out again, so that the source knows what it's asked for. */
function clean(value: unknown): unknown {
  if (typeof value === "string") return value.replaceAll(mark, "");
  if (Array.isArray(value)) return value.map(clean);
  if (isPlain(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, clean(v)]));
  return value;
}

const isPlain = (value: unknown): value is object => typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype;

/** The same source, with hostile answers. */
export function hostile<T extends object>(source: T): T {
  return new Proxy(source, {
    get(target, name) {
      const call: unknown = Reflect.get(target, name);
      if (typeof call !== "function") return call;
      return (...args: unknown[]) => {
        const answer: unknown = call.apply(target, args.map(clean));
        return answer instanceof Promise ? answer.then((a) => spoil(a, String(name))) : answer;
      };
    },
  });
}

const spoken = ["title", "aria-label", "aria-description", "aria-valuetext", "alt", "placeholder"];

/** Where a device could have the browser go. In a link of ours, a text is always encoded. */
const links = ["href", "src", "srcset", "action", "formaction", "poster", "data"];

/**
 * The fields that are on the page as they came, and where. What's in a form's field isn't looked at: it's sent the
 * way that it's there, so it can't be changed for showing it.
 */
export function shownAsTheyCame(): string[] {
  const found = new Set<string>();
  const look = (text: string | null, where: string) => {
    for (const [, field] of (text ?? "").matchAll(mark)) found.add(`${field}, in ${where}`);
  };
  look(document.title, "the page's title");
  const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) {
    const parent = texts.currentNode.parentElement;
    if (parent && parent.localName !== "textarea") look(texts.currentNode.textContent, tagOf(parent));
  }
  for (const name of [...spoken, ...links]) {
    for (const element of document.querySelectorAll(`[${name}]`)) look(element.getAttribute(name), `${name} of ${tagOf(element)}`);
  }
  return [...found];
}

const tagOf = ({ localName, className }: Element) => `<${localName}${className ? ` class="${className}"` : ""}>`;
