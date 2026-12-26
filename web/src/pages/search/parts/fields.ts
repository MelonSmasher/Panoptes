import type { FilterValue } from "../data/types";

/** The values that describe a service, sorted by what they're good for. */
export interface Sorted {
  /** What it is. */
  about: Group[];
  /** How it encrypts, and the details of its certificate. */
  tls: Group[];
  /** Numbers that stand for something, which are the same wherever that's the same. */
  fingerprints: Group[];
}

/** A filter, and every value that the service has for it. */
export interface Group {
  filter: string;
  values: string[];
}

/** These have places of their own on the page. */
const elsewhere = new Set(["product", "version", "app", "app.version", "self.maker", "self.model", "self.serial", "self.firmware", "http.title", "http.host", "http.status", "has_ssl", "ssh.weak", "ssh.shared"]);

const fingerprints = new Set([
  "hash",
  "http.favicon.hash",
  "http.title_hash",
  "http.html_hash",
  "http.headers_hash",
  "http.server_hash",
  "ssl.cert.fingerprint",
  "ssl.cert.serial",
  "ssl.jarm",
  "ssl.ja3s",
  "ssh.fingerprint",
  "ssh.hassh",
  "screenshot.hash",
]);

/** What a service's fields are called on a page. The search has names of its own for them, which people type. One that isn't here goes by that. */
const words: Record<string, string> = {
  cpe: "Software ID (CPE)",
  hash: "Banner hash",
  "http.component": "Web technology",
  "http.component_category": "Kind of web technology",
  "http.favicon.hash": "Favicon hash",
  "http.headers_hash": "HTTP header hash",
  "http.html_hash": "Page hash",
  "http.server_hash": "Server name hash",
  "http.title_hash": "Page title hash",
  "mdns.name": "Announced name",
  "mdns.service": "Announced service",
  "netbios.name": "Computer name",
  "netbios.workgroup": "Workgroup or domain",
  "screenshot.hash": "Screenshot hash",
  "screenshot.label": "Shown in the screenshot",
  "service.os": "Operating system",
  "smb.signing": "Signed messages",
  "smb.version": "File sharing version",
  "ssh.fingerprint": "Host key fingerprint",
  "ssh.hassh": "SSH server fingerprint (HASSH)",
  "ssh.type": "Host key type",
  "ssl.cert.alg": "Signature algorithm",
  "ssl.cert.extension": "Certificate extensions",
  "ssl.cert.fingerprint": "Certificate fingerprint",
  "ssl.cert.pubkey.bits": "Key size in bits",
  "ssl.cert.pubkey.type": "Key type",
  "ssl.cert.serial": "Certificate serial number",
  "ssl.chain_count": "Certificates sent",
  "ssl.cipher.bits": "Cipher strength in bits",
  "ssl.cipher.name": "Cipher",
  "ssl.cipher.version": "TLS version used",
  "ssl.ja3s": "TLS server fingerprint (JA3S)",
  "ssl.jarm": "TLS server fingerprint (JARM)",
  "ssl.version": "TLS versions offered",
  "upnp.location": "Description address",
  "upnp.nt": "Announced type",
  "upnp.server": "Announced software",
  "upnp.usn": "Unique service name",
};

export const fieldWords = (filter: string): string => words[filter] ?? filter;

/** Sorts fields into groups, and keeps their order. */
export function sortFields(fields: readonly FilterValue[]): Sorted {
  const sorted: Sorted = { about: [], tls: [], fingerprints: [] };
  for (const [filter, all] of Map.groupBy(fields, (f) => f.filter)) {
    if (elsewhere.has(filter)) continue;
    const group = fingerprints.has(filter) ? sorted.fingerprints : filter.startsWith("ssl.") ? sorted.tls : sorted.about;
    group.push({ filter, values: [...new Set(all.map((f) => f.value))] });
  }
  return sorted;
}
