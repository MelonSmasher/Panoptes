// What probing the made-up devices finds out, with the same banners and fields as the workers
// make.

import type { Certificate, Page, Reading, Service } from "../types";
import type { Screen } from "./screens";

const day = 86_400_000;

/** A service as a worker describes it, before it's known when. */
export interface Probed {
  port: number;
  transport?: "tcp" | "udp";
  protocol: string;
  product?: string;
  version?: string;
  /** The vendor and the name in its CPE, such as openbsd:openssh. */
  cpe?: string;
  os?: string;
  data: string;
  noLogin?: boolean;
  /** The name that it was asked by, if its address alone got no answer. */
  as?: string;
  page?: Page & { components?: [name: string, category: string, version?: string][]; favicon?: string };
  screen?: Screen;
  tls?: Tls;
  ssh?: string;
  /** The application that the web page belongs to, with its version if it says so. */
  app?: [name: string, version?: string];
  /** What the device says of itself when it's asked. */
  self?: { maker?: string; model?: string; serial?: string; firmware?: string };
  /** What a printer says of its toner and so on. */
  readings?: Reading[];
  /** The outdated algorithms that an SSH server offers. */
  weak?: string[];
  shares?: { versions: string[]; signing: "required" | "optional" | "off" };
  otherTlsUntried?: boolean;
}

interface Tls {
  names: string[];
  issuer: string;
  /** How many days it's still good for. Negative if it has expired. */
  days: number;
  versions?: string[];
  bits?: number;
}

/** A number that stands for a text, as the hashes in Shodan's data do. */
export function hashOf(text: string): number {
  let h = 0x811c9dc5;
  for (const c of text) h = Math.imul(h ^ c.codePointAt(0)!, 0x01000193);
  return h | 0;
}

const hex = (text: string, length: number) =>
  Array.from({ length: Math.ceil(length / 8) }, (_, i) => (hashOf(`${i} ${text}`) >>> 0).toString(16).padStart(8, "0"))
    .join("")
    .slice(0, length);

/** The service, with a value for every filter that has one, in the order of the filters. */
export function probed(from: Probed, key: string, ip: string, now: number, firstSeen: Date, lastSeen: Date): Service {
  const { port, transport = "tcp", protocol, product, version, cpe, os, data, noLogin = false, as, page, screen, tls, ssh, weak = [], app, self, shares, otherTlsUntried, readings } = from;
  // Some are good forever, which is written as the last date there is.
  const expires = tls && new Date(Math.min(now + tls.days * day, Date.UTC(9999, 11, 31, 23, 59, 59)));
  const certificate: Certificate | undefined = tls && {
    names: tls.names,
    issuer: tls.issuer,
    selfSigned: tls.names[0] === tls.issuer,
    expired: tls.days < 0,
    // Sites that sign their own mostly do it for a year.
    issued: expires && new Date(tls.days === Infinity ? now - 900 * day : expires.getTime() - (tls.days > 365 ? 3650 : 365) * day),
    expires,
  };
  const values: [filter: string, value: string | number | false | undefined][] = [
    ["product", product],
    ["version", version],
    ["cpe", cpe && `cpe:2.3:a:${cpe}:${version ?? "*"}:*:*:*:*:*:*:*`],
    ["service.os", os],
    ["app", app?.[0]],
    ["app.version", app?.[1]],
    ["self.maker", self?.maker],
    ["self.model", self?.model],
    ["self.serial", self?.serial],
    ["self.firmware", self?.firmware],
    ["hash", hashOf(data)],
    ["http.title", page?.title],
    ["http.host", as],
    ["http.status", page?.status],
    ...(page?.components ?? []).map(([name]): [string, string] => ["http.component", name]),
    ...(page?.components ?? []).flatMap(([name, , version]): [string, string][] => (version ? [["http.component_version", `${name} ${version}`]] : [])),
    ...[...new Set(page?.components?.map(([, category]) => category))].map((c): [string, string] => ["http.component_category", c]),
    ["http.favicon.hash", page?.favicon && hashOf(page.favicon)],
    ["http.title_hash", page?.title && hashOf(page.title)],
    ["http.html_hash", page?.title && hashOf(`<title>${page.title}</title>`)],
    ["http.headers_hash", page && hashOf(data.replace(/:.*/g, ""))],
    ["has_ssl", String(tls !== undefined)],
    ...(tls
      ? ([
          ...tls.names.map((name) => ["ssl.cert.subject.cn", name]),
          ["ssl.cert.issuer.cn", tls.issuer],
          ["ssl.cert.expired", String(tls.days < 0)],
          ["ssl.cert.expires", expires!.toISOString()],
          ["ssl.cert.fingerprint", hex(`sha1 ${tls.names.join()}`, 40)],
          ["ssl.cert.fingerprint", hex(`sha256 ${tls.names.join()}`, 64)],
          ["ssl.cert.serial", String(hashOf(tls.names.join()) >>> 0)],
          ["ssl.cert.alg", "sha256WithRSAEncryption"],
          ["ssl.cert.pubkey.bits", tls.bits ?? 2048],
          ["ssl.cert.pubkey.type", "rsa"],
          ["ssl.cert.extension", "subjectAltName"],
          ["ssl.chain_count", tls.names[0] === tls.issuer ? 1 : 2],
          ...(tls.versions ?? ["tlsv1.2", "tlsv1.3"]).map((v) => ["ssl.version", v]),
          ["ssl.cipher.name", "TLS_AES_128_GCM_SHA256"],
          ["ssl.cipher.bits", 128],
          ["ssl.cipher.version", (tls.versions ?? ["tlsv1.3"]).at(-1)],
          ["ssl.jarm", hex(`jarm ${product}`, 62)],
        ] as [string, string | number][])
      : []),
    ["ssh.type", ssh && "ssh-ed25519"],
    ["ssh.fingerprint", ssh && fingerprint(ssh)],
    ["ssh.hassh", ssh && hex(`hassh ${version}`, 32)],
    ...weak.map((a): [string, string] => ["ssh.weak", a]),
    ...(shares?.versions ?? []).map((v): [string, string] => ["smb.version", v]),
    ["smb.signing", shares?.signing],
    ["screenshot.hash", screen && hashOf(screen.text)],
    ["screenshot.label", screen?.login && "login"],
  ];
  return {
    key,
    port,
    transport,
    protocol,
    source: "active",
    data,
    product,
    version,
    page: page && { status: page.status, title: page.title, location: page.location },
    technologies: page?.components?.map(([name, kind, version]) => ({ name, kind, version })),
    certificate,
    screenshot: screen && { url: screen.url, taken: lastSeen, text: screen.text },
    noLogin,
    otherTlsUntried,
    readings: readings && { read: lastSeen, list: readings },
    ip,
    fields: values.flatMap(([filter, value]) => (value === undefined || value === false || value === "" ? [] : [{ filter, value: String(value) }])),
    firstSeen,
    lastSeen,
  };
}

const fingerprint = (key: string) => `SHA256:${btoa(hex(key, 32)).slice(0, 43)}`;

const head = (status: string, headers: Record<string, string>) =>
  [`HTTP/1.1 ${status}`, ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`)].join("\r\n");

interface Web extends Pick<Probed, "app" | "self" | "readings" | "product" | "version" | "cpe" | "os" | "screen" | "tls"> {
  title: string;
  components?: [string, string, string?][];
  status?: string;
}

export function web(port: number, { app, self, readings, title, components, status = "200 OK", screen, tls, product, version, cpe, os }: Web): Probed {
  const server = product && (version ? `${product}/${version}` : product);
  return {
    port,
    protocol: "http",
    app,
    self,
    readings,
    product,
    version,
    cpe,
    os,
    data: head(status, { ...(server && { Server: server }), "Content-Type": "text/html; charset=utf-8", "X-Frame-Options": "SAMEORIGIN" }),
    page: {
      status: parseInt(status),
      title,
      components,
      favicon: product,
    },
    screen,
    tls,
  };
}

/** A web server that only sends people to its encrypted twin. */
export const toTls = (port: number, host: string, more: Pick<Web, "product" | "version" | "cpe">): Probed => ({
  port,
  protocol: "http",
  ...more,
  data: head("301 Moved Permanently", { Location: `https://${host}/`, "Content-Length": "0" }),
  page: { status: 301, location: `https://${host}/` },
});

export const openssh = (host: string, version: string, distribution: string, os: string, weak: string[] = []): Probed => ({
  port: 22,
  protocol: "ssh",
  product: "OpenSSH",
  version,
  cpe: "openbsd:openssh",
  os,
  data: [
    `SSH-2.0-OpenSSH_${version} ${distribution}`,
    "Key type: ssh-ed25519",
    `Fingerprint: ${fingerprint(host)}`,
    "",
    "Kex Algorithms:",
    "\tsntrup761x25519-sha512@openssh.com",
    "\tcurve25519-sha256",
    "",
    "Encryption Algorithms:",
    "\tchacha20-poly1305@openssh.com",
    "\taes256-gcm@openssh.com",
  ].join("\n"),
  ssh: host,
  weak,
});

export const smb = (computer: string, os: string, old = false): Probed => ({
  port: 445,
  protocol: "smb",
  os,
  data: ["SMB 3.0.2", `signing: ${old ? "optional" : "required"}`, `computer: ${computer}`, ...(old ? ["SMB 1: on"] : [])].join("\n"),
  shares: { versions: old ? ["1", "3.0.2"] : ["3.0.2"], signing: old ? "optional" : "required" },
});

export const rdp = (computer: string, days: number): Probed => ({
  port: 3389,
  protocol: "rdp",
  os: "Windows 11",
  data: ["Remote Desktop Protocol", `Computer: ${computer}`, "Network Level Authentication: required"].join("\n"),
  tls: { names: [computer], issuer: computer, days, versions: ["tlsv1.2"] },
  otherTlsUntried: true,
});

export const redis: Probed = {
  port: 6379,
  protocol: "redis",
  product: "Redis",
  version: "7.2.4",
  cpe: "redis:redis",
  os: "Linux",
  noLogin: true,
  data: ["# Server", "redis_version:7.2.4", "redis_mode:standalone", "os:Linux 6.6.31 aarch64", "tcp_port:6379"].join("\n"),
};

export const rtsp = (realm: string): Probed => ({
  port: 554,
  protocol: "rtsp",
  data: ["RTSP/1.0 401 Unauthorized", "CSeq: 1", `WWW-Authenticate: Digest realm="${realm}"`].join("\r\n"),
});

export const dns = (product: string, version: string, cpe: string): Probed => ({
  port: 53,
  transport: "udp",
  protocol: "dns",
  product,
  version,
  cpe,
  data: ["DNS server", `version.bind: ${product}-${version}`].join("\n"),
});
