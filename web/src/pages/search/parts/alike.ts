import type { Service } from "../data/types";

/** Services of one device that say the same, at one address or several. */
export interface Alike {
  /** Stands for all of them. */
  service: Service;
  all: Service[];
}

/** What changes with each answer, or with each picture of it. */
const passing = new Set(["hash", "http.headers_hash", "screenshot.hash", "screenshot.label"]);

/** All that a service says, without when, and without the address that it says that at. */
function said(s: Service): string {
  const { port, transport, protocol, product, version, page, passedOn, askedAs, noLogin, certificate, sameKey, technologies, readings } = s;
  const sites = s.sites?.map(({ alsoAt: _, ...site }) => site);
  const all = JSON.stringify([port, transport, protocol, product, version, page, passedOn, askedAs, noLogin, certificate, sameKey, technologies, readings?.list, sites, s.fields.filter((f) => !passing.has(f.filter))]);
  return s.ip ? all.replace(new RegExp(`(?<![\\d.])${s.ip.replaceAll(".", "\\.")}(?!\\d|\\.\\d)`, "g"), "") : all;
}

/**
 * A router answers the same at each of its addresses, and that's one thing to read and not eleven. What a link leads to stands for the others,
 * or else one with a picture. What was only announced has no address, and stays as it is.
 */
export function alike(services: Service[], chosen: (s: Service) => boolean = () => false): Alike[] {
  return [...Map.groupBy(services, (s) => (s.source === "passive" ? s.key : said(s))).values()].map((all) => ({ service: all.find(chosen) ?? all.find((s) => s.screenshot) ?? all[0]!, all }));
}
