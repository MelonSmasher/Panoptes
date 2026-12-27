// Made-up devices on made-up networks, using only the address ranges set aside for examples.

import type { Binding, Device, Facts, Kind, Named, ProbableMaker, Report, Service, Status, TimelineEntry, WebSite } from "../types";
import { hypervisors } from "../../parts/virtual";
import { isNew } from "./evaluate";
import { dns, openssh, probed, rdp, redis, rtsp, smb, toTls, web, type Probed } from "./probed";
import { screens } from "./screens";

export interface SampleDevice extends Device {
  timeline: TimelineEntry[];
  /** What the rules say, once somebody has said something else. */
  worked?: Facts;
  /** How many frames went wrong in a week on the switch port that it's plugged into. */
  portErrors?: number;
}

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

const named = (prefix: string, name: string): Named => ({ id: `${prefix}_${name.toLowerCase().replace(/\W+/g, "-")}`, name });
const sites: Record<string, Named> = { office: named("site", "Office"), warehouse: named("site", "Warehouse"), lab: named("site", "Lab") };
const eyes: Record<string, Named> = { office: named("eye", "eye-office"), warehouse: named("eye", "eye-warehouse"), lab: named("eye", "eye-lab") };
const spaces = { main: named("aspace", "main"), guest: named("aspace", "guest"), lab: named("aspace", "lab") };
/** How long ago somebody marked the guests' network. The sample of the settings says the same. */
export const visitorsMarked = 80 * day;
type Place = string;

/** Eyes that are offline, and for how long. Nobody has looked for their devices since. */
export const offlineFor: Record<string, number> = { lab: 3 * hour, site_eastmere: 26 * hour };

/** The sites that a full sample has on top. Each uses the same addresses again, as branches do. */
export const branches = ["Ashgrove", "Birchwater", "Coldharbour", "Dunfell", "Eastmere", "Fallowmere", "Greyhollow", "Highfen", "Ironfell", "Juniper Quay", "Kestrel Rise", "Larkmoor", "Millfen", "Northwharf"].map((name) => ({
  site: named("site", name),
  space: named("aspace", name),
  eye: named("eye", `eye-${name.toLowerCase().replace(" ", "-")}`),
}));

const networks: Record<string, { space: Named; v4: string; v6?: string }> = {
  office: { space: spaces.main, v4: "192.0.2.", v6: "2001:db8:10::" },
  warehouse: { space: spaces.main, v4: "198.51.100." },
  lab: { space: spaces.lab, v4: "192.0.2.", v6: "2001:db8:20::" },
  guest: { space: spaces.guest, v4: "203.0.113." },
};
for (const { site, space, eye } of branches) {
  sites[site.id] = site;
  eyes[site.id] = eye;
  networks[site.id] = { space, v4: "192.0.2." };
}

interface Heard {
  protocol: string;
  port: number;
  transport?: "tcp" | "udp";
  data: string;
  fields: Record<string, string>;
}

const mdns = (type: string, port: number, name: string, host: string, txt: string[]): Heard => ({
  protocol: "mdns",
  port,
  transport: type.endsWith("_udp") ? "udp" : "tcp",
  data: [`${name}.${type}.local`, `SRV 0 0 ${port} ${host}.local`, ...txt.map((t) => `TXT ${t}`)].join("\n"),
  fields: { "mdns.service": type, "mdns.name": name },
});

const upnp = (nt: string, uuid: string, server: string, location: string): Heard => ({
  protocol: "upnp",
  port: 1900,
  transport: "udp",
  data: ["NOTIFY * HTTP/1.1", "HOST: 239.255.255.250:1900", "CACHE-CONTROL: max-age=1800", `LOCATION: ${location}`, `NT: ${nt}`, "NTS: ssdp:alive", `SERVER: ${server}`, `USN: uuid:${uuid}::${nt}`].join("\r\n"),
  fields: { "upnp.nt": nt, "upnp.usn": `uuid:${uuid}::${nt}`, "upnp.server": server, "upnp.location": location },
});

const netbios = (name: string, group: string): Heard => ({
  protocol: "netbios",
  port: 137,
  transport: "udp",
  data: [`${name}<00> unique registered`, `${group}<00> group registered`, `${name}<20> unique registered`].join("\n"),
  fields: { "netbios.name": name, "netbios.workgroup": group },
});

const databases = ["redis", "memcached", "mongodb", "postgresql", "mysql", "mssql"];

/** What Panoptes makes of the services, in the order that the server has them. */
function ruleTagsOf(services: Service[], now: number): string[] {
  const certificates = services.flatMap((s) => s.certificate ?? []);
  const soon = now + 14 * day;
  const tags = [
    certificates.some((c) => c.expired) && "cert-expired",
    certificates.some((c) => !c.expired && c.expires && c.expires.getTime() < soon) && "cert-expiring",
    services.some((s) => databases.includes(s.protocol)) && "database",
    certificates.some((c) => c.selfSigned) && "self-signed",
  ];
  return tags.filter((tag) => tag !== false);
}

/** Signs of what a device is, the surest first: a filter, how its value starts, and what the server's rules make of that. */
const signs: [filter: string, value: string, type: string, confidence: number, why: string][] = [
  ["mdns.service", "_ipp._tcp", "printer", 0.95, "Printers announce this service for AirPrint and driverless printing."],
  ["mdns.service", "_rtsp._tcp", "webcam", 0.85, "Cameras announce their video like this."],
  ["mdns.service", "_smb._tcp", "storage-misc", 0.85, "Storage announces its shares."],
  ["upnp.nt", "urn:schemas-upnp-org:device:InternetGatewayDevice", "broadband router", 0.9, "Routers offer to open ports like this."],
  ["mdns.service", "_googlecast._tcp", "media device", 0.9, "Televisions announce that something can be played on them."],
  ["mdns.service", "_spotify-connect._tcp", "media device", 0.85, "Speakers announce that something can be played on them."],
  ["mdns.service", "_hap._tcp", "specialized", 0.7, "Things for a smart home announce themselves like this."],
  ["dhcp.vendor_class", "Meridian", "VoIP phone", 0.95, "Desk phones name their model when they ask for an address."],
  ["dhcp.vendor_class", "northgate-ap", "WAP", 0.95, "This maker's access points call themselves that when they ask for an address."],
  ["dhcp.vendor_class", "android-dhcp", "phone", 0.7, "Android asks for an address like this."],
  ["dhcp.vendor_class", "MSFT", "general purpose", 0.6, "Windows asks for an address like this."],
];

/** As the server's rules would have it, for what the samples show of themselves. */
function kindOf(services: Service[], dhcp: Blueprint["dhcp"]): Kind {
  const seen = [...services.flatMap((s) => s.fields), { filter: "dhcp.vendor_class", value: dhcp?.vendorClass ?? "" }];
  for (const [filter, start, type, confidence, why] of signs) {
    const found = seen.find((f) => f.filter === filter && f.value.startsWith(start));
    if (found) return { type, workedOut: type, confidence, reasons: [{ rule: "sample", type, because: [`${filter} "${found.value}"`], overruled: false, why }] };
  }
  return { type: "", workedOut: "", confidence: 0, reasons: [] };
}

/** What some of the others run, by what they say when they ask for an address or before a login. */
function runs(services: Service[], dhcp: Blueprint["dhcp"], at: Date, paid: boolean): Facts {
  const android = dhcp?.vendorClass?.match(/^android-dhcp-(\d+)/);
  if (android) return says(at, dhcp!.vendorClass!, { system: "Android", version: android[1] });
  if (dhcp?.vendorClass !== "MSFT 5.0") return {};
  const facts = says(at, "MSFT 5.0", services.some((s) => s.port === 445 && s.source === "active") ? { system: "Windows", version: paid ? "10 22H2" : "11 23H2" } : { system: "Windows", probably: true });
  if (facts.system?.version) facts.system.support = paid
    ? { end: "2025-10-14", ended: false, regularEnded: true, paidUntil: "2028-10-10", probable: false }
    : { end: "2026-11-10", ended: true, allEditions: true, probable: false };
  return facts;
}

/** What a polled device says about itself. */
export function says(readAt: Date, seen: string, { maker, model, models = [], firmware, product, system, version = "", on = ["", ""], probably = false, guess = false }: Saying): Facts {
  const fact = (value: string, several: string[] = []) => ({ value, several, probably, readAt, from: "itself" as const, reasons: [{ rule: "sample", type: value || several.join(", "), because: [`snmp.description "${seen}"`], overruled: false, why: "This maker's devices describe themselves like this." }] });
  const name = product ?? system;
  return {
    maker: maker ? fact(maker) : undefined,
    model: model || models.length > 0 ? fact(model ?? "", models) : undefined,
    firmware: firmware ? fact(firmware) : undefined,
    system: name ? { ...fact(name), probably: probably || guess, key: name.toLowerCase().replace(/\W+/g, "-"), version, builtOn: on[0], builtOnVersion: on[1], product: product !== undefined } : undefined,
  };
}

function virtualOn(key: string, by: "address" | "card", readAt: Date): Facts["virtual"] {
  const reason = (rule: string, because: string, why: string) => ({ rule, type: hypervisors[key]!, because: [because], overruled: false, why });
  const address = reason("address-of-a-guest", `address of a guest "${key}"`, "Hypervisors give their guests addresses from a block of their own, and none of its addresses belongs to a network card. Containers can have such an address too.");
  const card = reason("vmware-network-card", 'snmp.interface "vmxnet3 Ethernet Adapter"', "Only virtual machines on VMware have this network card.");
  return { value: hypervisors[key]!, key, several: [], onProbably: false, ...(by === "card" ? { probably: false, from: "itself", readAt, reasons: [card, address] } : { probably: true, from: "address", reasons: [address] }) };
}

function caddy(readAt: Date): Facts["reverseProxy"] {
  const reasons = [{ rule: "caddy-via", type: "Caddy", because: ['"Caddy" in the Via header', 'port "443/tcp"'], overruled: false, why: "Caddy put its name on the answer it passed on." }];
  return { value: "Caddy", key: "caddy", several: [], probably: false, from: "ports", readAt, reasons };
}

function haproxy(readAt: Date): Facts["reverseProxy"] {
  const reasons = [{ rule: "haproxy-statistics", type: "HAProxy", because: ['title "Statistics Report for HAProxy"', 'port "8404/tcp"'], overruled: false, why: "HAProxy's own statistics page answers here." }];
  return { value: "HAProxy", key: "haproxy", several: [], probably: false, from: "ports", readAt, reasons };
}

interface Saying {
  maker?: string;
  model?: string;
  models?: string[];
  firmware?: string;
  product?: string;
  system?: string;
  version?: string;
  on?: [name: string, version: string];
  probably?: boolean;
  /** Only the system is probable. */
  guess?: boolean;
}

interface Blueprint {
  name?: string;
  vendor?: string;
  /** Who probably made it, in place of a vendor. Its address is one bit away from theirs. */
  probably?: ProbableMaker;
  place: Place;
  network?: keyof typeof networks;
  /** The last part of its address. */
  host: number;
  /** An address it had before. */
  before?: number;
  v6?: boolean;
  tags?: string[];
  randomized?: boolean;
  /** It has been in another network than the guests' as well, so it's no visitor. */
  elsewhere?: boolean;
  status?: Status;
  contested?: boolean;
  known?: boolean;
  notes?: string;
  /** How long ago it was first and last seen. */
  first: number;
  last: number;
  dhcp?: { vendorClass?: string; fingerprint: string };
  /** Announces its name over mDNS too. */
  local?: boolean;
  heard?: (ip: string, host: string) => Heard[];
  /** What answered when its ports were probed. */
  answers?: Probed[];
  /** What it says itself, and in which words. */
  says?: [seen: string, Saying];
  /** An eye that isn't there any more, and that was the only one to see it. */
  unwatchedBy?: string;
  /** It answers ARP for others. */
  answers4?: number;
  /** Only a router still has its address, and this is how long ago anybody else noticed it last. */
  remembered?: number;
  /** Two eyes don't agree on who has its address. */
  disputed?: boolean;
  /** Its vendor only made the network part. */
  partOnly?: boolean;
  /** What it runs on. Its address says so, or a network card as well. */
  virtual?: [on: string, by: "address" | "card"];
  /** It passes requests on, and one of its ports shows that. */
  proxy?: "haproxy" | "caddy";
}

const uuid = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;

const windows = { vendorClass: "MSFT 5.0", fingerprint: "1,3,6,15,31,33,43,44,46,47,119,121,249,252" };
const phone = { vendorClass: "android-dhcp-16", fingerprint: "1,3,6,15,26,28,51,58,59,43" };
const embedded = { vendorClass: "udhcp 1.36.1", fingerprint: "1,3,6,12,15,28,42" };
const linux = { fingerprint: "1,2,6,12,15,26,28,121,3,33,40,41,42,119,249,252,17" };

const printer = (name: string, model: string) => (_: string, host: string): Heard[] => [
  mdns("_ipp._tcp", 631, name, host, ["txtvers=1", "rp=ipp/print", `ty=${model}`, "pdl=application/pdf,image/urf", "Color=T", "Duplex=T"]),
  mdns("_pdl-datastream._tcp", 9100, name, host, [`ty=${model}`]),
  mdns("_http._tcp", 80, `${name} (admin)`, host, ["path=/"]),
];

const screen = (name: string, model: string, n: number) => (ip: string, host: string): Heard[] => [
  mdns("_googlecast._tcp", 8009, name, host, [`md=${model}`, `fn=${name}`, "ca=463365", "st=0"]),
  upnp("urn:schemas-upnp-org:device:MediaRenderer:1", uuid(n), "Linux/5.15 UPnP/1.0 PellucidCast/3.2", `http://${ip}:8008/ssdp/device-desc.xml`),
];

const speaker = (name: string, n: number) => (ip: string, host: string): Heard[] => [
  mdns("_spotify-connect._tcp", 4070, name, host, ["CPath=/zc/0", "VERSION=1.0"]),
  mdns("_airplay._tcp", 7000, name, host, ["model=Halcyon One", "srcvers=377.40.00", "flags=0x4"]),
  upnp("urn:schemas-upnp-org:device:ZonePlayer:1", uuid(n), "Linux UPnP/1.0 Halcyon/14.6", `http://${ip}:1400/xml/device_description.xml`),
];

const nas = (name: string, n: number) => (ip: string, host: string): Heard[] => [
  mdns("_smb._tcp", 445, name, host, []),
  mdns("_adisk._tcp", 9, name, host, ["sys=waMa=0,adVF=0x100", "dk0=adVN=backups,adVF=0x82"]),
  mdns("_ssh._tcp", 22, name, host, []),
  upnp("upnp:rootdevice", uuid(n), "Tamarind/7.2 UPnP/1.0", `http://${ip}:5000/desc/root.xml`),
  netbios(name.toUpperCase(), "WORKGROUP"),
];

const workstation = (name: string) => (): Heard[] => [netbios(name.toUpperCase(), "FERNWOOD")];

const camera = (name: string) => (_: string, host: string): Heard[] => [
  mdns("_rtsp._tcp", 554, name, host, ["path=/stream1"]),
  mdns("_http._tcp", 80, name, host, ["path=/", "macaddress=redacted"]),
];

/** The certificates that the made-up organization signs itself, and one that nobody else did. */
const signed = (host: string, days: number) => ({ names: [`${host}.example.com`, host], issuer: "Fernwood Internal CA", days });
const selfSigned = (name: string, days: number) => ({ names: [name], issuer: name, days });

const printerPages = (model: string, serial?: string): Probed[] => [
  web(80, { title: `${model} – Status`, product: "Brightleaf EWS", version: "4.1", components: [["jQuery", "JavaScript libraries"]], screen: screens.printer }),
  {
    port: 631, protocol: "http", data: ["HTTP/1.1 200 OK", "Server: IPP/2.0", "Content-Type: application/ipp"].join("\r\n"),
    self: serial ? { maker: "Brightleaf", model, serial, firmware: "4.1.7" } : undefined,
    readings: serial ? [
      { kind: "supply left", name: "Black toner", value: 40 },
      { kind: "supply left", name: "Drum" },
      { kind: "waste full", name: "Waste container", value: 75 },
      { kind: "pages printed", name: "", value: 12_408 },
    ] : undefined,
  },
  { port: 9100, protocol: "", data: "" },
];

const cameraPages = (name: string): Probed[] => [
  web(80, { title: `Osprey O3 – ${name}`, product: "lighttpd", version: "1.4.59", cpe: "lighttpd:lighttpd", screen: screens.camera }),
  rtsp("Osprey O3"),
];

const blueprints: Blueprint[] = [
  { name: "gw-office", vendor: "Northgate Networks", place: "office", host: 1, answers4: 24, v6: true, tags: ["network", "critical"], known: true, first: 412 * day, last: minute, notes: "Main router. The spare is in the server room, top shelf.",
    heard: (ip) => [upnp("urn:schemas-upnp-org:device:InternetGatewayDevice:1", uuid(1), "Linux/6.1 UPnP/1.1 MiniUPnPd/2.3.3", `http://${ip}:5000/rootDesc.xml`)],
    answers: [
      dns("dnsmasq", "2.90", "thekelleys:dnsmasq"),
      toTls(80, "192.0.2.1", { product: "nginx", version: "1.24.0", cpe: "f5:nginx" }),
      web(443, { title: "Northgate Gateway – Sign in", product: "nginx", version: "1.24.0", cpe: "f5:nginx", components: [["Vue.js", "JavaScript frameworks"]], screen: screens.gateway, tls: { ...selfSigned("northgate.local", -41), versions: ["tlsv1", "tlsv1.1", "tlsv1.2"] } }),
    ] },
  { name: "tank", vendor: "Tamarind Storage", place: "office", host: 10, before: 48, v6: true, tags: ["storage", "critical"], known: true, first: 398 * day, last: 2 * minute, dhcp: linux, local: true, heard: nas("tank", 10),
    answers: [
      openssh("tank", "9.2p1", "Debian-2+deb12u3", "Debian"),
      toTls(80, "tank.example.com", { product: "nginx", version: "1.24.0", cpe: "f5:nginx" }),
      web(443, { title: "Tamarind Station – Sign in", app: ["Tamarind Station", "7.2"], product: "nginx", version: "1.24.0", cpe: "f5:nginx", os: "Debian", components: [["jQuery", "JavaScript libraries", "3.6.0"], ["React", "JavaScript frameworks"], ["Tamarind Station", "Network storage"]], screen: screens.nas, tls: signed("tank", 12) }),
      smb("TANK", "Samba 4.17", true),
      { port: 5432, protocol: "postgresql", product: "PostgreSQL", cpe: "postgresql:postgresql", data: "PostgreSQL\nSSL: yes", tls: { ...signed("tank", 12), versions: ["tlsv1.3"] }, otherTlsUntried: true },
    ],
    notes: "Backups run at 02:00." },
  { name: "prn-front-desk", vendor: "Brightleaf Imaging", place: "office", host: 21, tags: ["printer"], known: true, first: 390 * day, last: 4 * minute, dhcp: embedded, local: true, heard: printer("Front Desk Printer", "Brightleaf L420"), answers: printerPages("Brightleaf L420", "BL42-90817") },
  { name: "prn-accounts", vendor: "Brightleaf Imaging", place: "office", host: 22, tags: ["printer"], known: true, first: 388 * day, last: 9 * minute, dhcp: embedded, local: true, heard: printer("Accounts Printer", "Brightleaf L420"), answers: printerPages("Brightleaf L420") },
  { name: "prn-labels", vendor: "Brightleaf Imaging", place: "warehouse", host: 23, tags: ["printer"], known: true, first: 201 * day, last: 6 * minute, dhcp: embedded, local: true, heard: printer("Shipping Labels", "Brightleaf T80 Thermal") },
  { name: "meeting-room-tv", vendor: "Pellucid Display", place: "office", host: 31, tags: ["av"], known: true, first: 167 * day, last: 3 * minute, dhcp: embedded, local: true, heard: screen("Meeting Room", "Pellucid 65Q", 31) },
  { name: "lobby-display", vendor: "Pellucid Display", place: "office", host: 32, tags: ["av"], first: 150 * day, last: 12 * minute, dhcp: embedded, local: true, heard: screen("Lobby", "Pellucid 43S", 32) },
  { name: "kitchen-speaker", vendor: "Halcyon Audio", place: "office", host: 33, before: 77, tags: ["av"], first: 96 * day, last: 7 * minute, dhcp: embedded, local: true, heard: speaker("Kitchen", 33) },
  { name: "studio-speaker", vendor: "Halcyon Audio", place: "lab", host: 34, tags: ["av"], first: 71 * day, last: 41 * minute, dhcp: embedded, local: true, heard: speaker("Studio", 34) },
  { name: "cam-dock-1", vendor: "Osprey Vision", place: "warehouse", host: 41, tags: ["camera"], known: true, first: 240 * day, last: 2 * minute, dhcp: embedded, local: true, heard: camera("Dock 1"), answers: cameraPages("Dock 1") },
  { name: "cam-dock-2", vendor: "Osprey Vision", place: "warehouse", host: 42, tags: ["camera"], known: true, first: 240 * day, last: 2 * minute, dhcp: embedded, local: true, heard: camera("Dock 2"), answers: cameraPages("Dock 2") },
  { name: "cam-aisle-7", vendor: "Osprey Vision", place: "warehouse", host: 43, unwatchedBy: "eye-annex", tags: ["camera"], first: 240 * day, last: 9 * day, status: "stale", dhcp: embedded, local: true, heard: camera("Aisle 7") },
  { name: "scope-2", vendor: "Quillon Instruments", place: "lab", host: 51, disputed: true, v6: true, known: true, first: 320 * day, last: 18 * minute, dhcp: linux, local: true,
    heard: (_, host) => [mdns("_lxi._tcp", 80, "Quillon QS2104 Oscilloscope", host, ["Manufacturer=Quillon Instruments", "Model=QS2104", "FirmwareVersion=04.08.01"]), mdns("_scpi-raw._tcp", 5025, "Quillon QS2104 Oscilloscope", host, ["Model=QS2104"])],
    answers: [{ port: 5025, protocol: "", data: "Quillon Instruments,QS2104,QS0421,04.08.01" }] },
  { name: "bench-pi", vendor: "Raspberry Pi Foundation", says: ["Raspberry Pi Foundation", { maker: "Raspberry Pi", model: "Raspberry Pi", system: "Debian", guess: true }], place: "office", host: 52, v6: true, contested: true, first: 44 * day, last: minute, dhcp: linux, local: true,
    heard: (_, host) => [mdns("_ssh._tcp", 22, "bench-pi", host, []), mdns("_sftp-ssh._tcp", 22, "bench-pi", host, [])],
    answers: [
      openssh("bench-pi", "9.2p1", "Raspbian-2+deb12u2", "Raspbian"),
      web(3000, { title: "Bench dashboards", product: "Grafana", version: "11.2.0", cpe: "grafana:grafana", status: "302 Found", components: [["Grafana", "Analytics"]] }),
      redis,
    ] },
  { name: "thermostat-east", vendor: "Fennel Home", place: "office", host: 51, tags: ["iot"], first: 280 * day, last: 5 * minute, remembered: 4 * hour, dhcp: embedded, local: true,
    heard: (_, host) => [mdns("_hap._tcp", 51827, "Thermostat East", host, ["md=Fennel T3", "pv=1.1", "ci=9", "sf=0"])] },
  { place: "warehouse", host: 200, status: "provisional", first: 5 * hour, last: 35 * minute },
  { name: "scale-4.dc.example.net", place: "warehouse", host: 204, status: "provisional", first: 11 * day, last: 35 * minute },
  { place: "warehouse", host: 219, status: "provisional", first: 21 * minute, last: 21 * minute },
  { place: "office", network: "guest", host: 66, vendor: undefined, randomized: true, elsewhere: true, first: 3 * hour, last: 8 * minute, name: "Free Wi-Fi \u202egnp.tesni\u202c", dhcp: phone,
    says: ["<script>alert(4)</script> \u202e1.2.3", { maker: "<b>Trusted</b>\u202enoitaroproC\u202c", model: `Router-${"9".repeat(50)}\u200b`, firmware: "1.2.3\u202e4.5\u202c", system: "Linux", version: "\u202e6.1" }],
    heard: (_, host) => [mdns("_http._tcp", 8080, "<img src=x onerror=alert(1)>\u200b", host, ["path=/\x1b[31mred\x1b[0m", "note=\u202eevil\u202c <script>alert(document.domain)</script>", "\0\x01\x02\xff"])],
    answers: [
      web(8443, { self: { maker: "<b>Trusted</b>\u202ecnI\u202c", model: "X\u200b9", serial: "<script>alert(5)</script>", firmware: "\u202e1.2" }, readings: [{ kind: "supply left", name: "<b>Toner</b>\u202e%001", value: 3 }], title: "<img src=x onerror=alert(2)> \u202egnitteS\u202c", product: "evil\u200b\"/><script>", version: "1\u202e0.9", components: [["<b>X</b>", "\x1b[31m"]], screen: screens.hostile, tls: selfSigned("*.evil.example\u202e<script>alert(3)</script>", 900) }),
    ] },
];

for (const [i, person] of ["alder", "birch", "cedar", "elm", "hazel", "juniper", "larch", "maple", "oak", "pine", "rowan", "willow"].entries()) {
  const lab = i % 4 === 3;
  const os = person === "maple" ? "Windows 10" : "Windows 11";
  blueprints.push({
    name: `ws-${person}`, vendor: "Corvid Systems", place: lab ? "lab" : "office", host: 100 + i, before: i % 3 === 0 ? 180 + i : undefined, v6: i % 2 === 0,
    partOnly: person === "juniper",
    virtual: person === "oak" ? ["vmware", "card"] : person === "pine" ? ["proxmox", "address"] : undefined,
    tags: i % 5 === 0 ? ["approved", "finance"] : ["approved"], known: true, first: (60 + i * 13) * day, last: i === 7 ? 16 * day : (3 + i * 5) * minute, status: i === 7 ? "stale" : "active",
    dhcp: windows, heard: workstation(`ws-${person}`),
    // Laptops that are only there now and then haven't been probed.
    answers: i % 4 === 1 ? undefined : [smb(`WS-${person.toUpperCase()}`, os), { ...rdp(`WS-${person.toUpperCase()}`, 20 + i * 14), os }],
  });
}
for (let i = 0; i < 9; i++) {
  blueprints.push({
    vendor: "Meridian Telecom", name: `phone-${201 + i}`, place: i < 6 ? "office" : "warehouse", host: 130 + i, tags: ["voip"], known: i !== 5, first: (180 + i) * day, last: (1 + i * 2) * minute,
    dhcp: { vendorClass: "Meridian M7 SIP 5.9.2", fingerprint: "1,3,6,7,12,15,42,66,150,159,160" },
    answers: [web(80, { title: "Meridian M7", self: { maker: "Meridian", model: "M7", serial: `MRD7-0042-${1187 + i}`, firmware: "5.9.2" }, product: "Meridian httpd", version: "5.9.2", screen: screens.phone })],
  });
}
for (let i = 0; i < 14; i++) {
  blueprints.push({
    place: "office", network: "guest", host: 80 + i, randomized: true, name: i % 3 === 0 ? undefined : i === 2 ? "Galaxy-S23-Ultra" : `Pixel-${i}`, first: (i * i * 3 + 1) * hour, last: i > 11 ? 8 * day : (2 + i * 5) * minute, status: i > 11 ? "stale" : "active", dhcp: phone,
  });
}
for (let i = 0; i < 6; i++) {
  blueprints.push({
    name: `ap-${["lobby", "east", "west", "dock", "mezzanine", "lab"][i]}`, vendor: i < 5 ? "Northgate Networks" : undefined, place: i < 3 ? "office" : i < 5 ? "warehouse" : "lab", host: 2 + i, tags: ["network"], known: true, first: 405 * day, last: (1 + i) * minute,
    probably: i < 5 ? undefined : { name: "Northgate Networks", sign: "title", said: "Northgate AP" },
    dhcp: { vendorClass: "northgate-ap", fingerprint: "1,3,6,12,15,43" },
    says: i < 5 ? ["NG-AP7 6.7.1", { maker: "Northgate", model: "NG-AP7", firmware: "6.7.1", product: "Northgate Edge" }] : undefined,
    answers: [openssh(i < 3 ? "northgate-ap" : `ap-${i}`, "8.4p1", "", "Linux", ["diffie-hellman-group14-sha1", "ssh-rsa"]), web(443, { title: "Northgate AP", product: "nginx", version: "1.22.1", cpe: "f5:nginx", tls: selfSigned("northgate-ap", Infinity) })],
  });
}
// These haven't been seen in longer than a search covers unless it's asked to.
for (let i = 0; i < 4; i++) {
  blueprints.push({ name: `old-laptop-${i + 1}`, vendor: "Corvid Systems", place: "office", host: 240 + i, first: 500 * day, last: (45 + i * 20) * day, status: "stale", dhcp: windows, heard: workstation(`old-laptop-${i + 1}`) });
}
// The Wi-Fi of a laptop that's plugged in as well. It calls itself the same.
blueprints.push({ name: "ws-birch", vendor: "Corvid Systems", place: "office", host: 161, first: 73 * day, last: 21 * minute, dhcp: windows });

/** What nobody has seen for so long that the search leaves it out. */
const hiddenOnes: Blueprint[] = [
  ...[31, 31, 31, 32, 34, 41, 43, 58, 77].map((last, i): Blueprint => ({
    name: ["iPhone", "Galaxy-S23", undefined, "iPhone", "iPad", "iPhone", "android", "iPhone", "iPhone"][i], place: "office", network: "guest", host: 120 + i, randomized: true, first: (last + 1 + i * 9) * day, last: last * day, status: "retired", dhcp: phone,
  })),
  { name: "ws-gorse", vendor: "Corvid Systems", place: "office", host: 171, first: 610 * day, last: 93 * day, status: "retired", dhcp: windows, heard: workstation("ws-gorse") },
  { name: "prn-attic", vendor: "Brightleaf Imaging", place: "warehouse", host: 44, tags: ["printer"], known: true, first: 700 * day, last: 131 * day, status: "retired", dhcp: embedded },
  { vendor: "Osprey Vision", place: "warehouse", host: 61, first: 640 * day, last: 131 * day, status: "retired", dhcp: embedded },
  { name: "bench-scope", vendor: "Halden Instruments", place: "lab", host: 77, v6: true, first: 480 * day, last: 402 * day, status: "retired", dhcp: linux },
];

function build(plan: Blueprint, index: number, now: number): SampleDevice {
  const ago = (ms: number) => new Date(now - ms);
  const missed = (plan.status ?? "active") === "active" ? offlineFor[plan.place] : undefined;
  const [first, last] = [ago(plan.first), ago(plan.last + (missed ?? 0))];
  const { space, v4, v6 } = networks[plan.network ?? plan.place]!;
  const eye = eyes[plan.place]!;
  const report = (method: string, from = first, to = last): Report => ({ method, eye, firstSeen: from, lastSeen: to });
  // The guests' network is marked as one for visitors. Whoever isn't seen there for a day is hidden.
  const visitor = plan.network === "guest" && !plan.elsewhere && !plan.known && !plan.tags && !plan.notes;
  const status = visitor && plan.last > day ? "retired" : (plan.status ?? "active");
  const ended = status === "stale" || status === "retired" ? last : undefined;
  const hidden = status === "retired" ? ago(plan.last - (visitor ? 1 : plan.randomized ? 30 : 90) * day) : undefined;
  const moved = ago(plan.first * 0.4);
  const ip = v4 + plan.host;
  const label = plan.name?.split(".")[0] ?? "";
  const hex = (n: number) => n.toString(16).padStart(2, "0");
  const mac = `${plan.randomized || plan.probably ? "02" : "00"}:00:5e:00:${hex(0x53 + (index >> 8))}:${hex(index & 255)}`;
  const sweep = status === "provisional" ? "ip_sweep" : "arp_sweep";

  const bindings: Binding[] = [
    { ip, space, from: plan.before ? moved : first, to: ended, contested: plan.contested ?? false, reports: [report(sweep, plan.before ? moved : first), ...(plan.dhcp ? [report("dhcp", plan.before ? moved : first, ago(plan.last + 3 * hour))] : [])] },
  ];
  if (plan.v6 && v6) {
    bindings.push({ ip: `${v6}${plan.host.toString(16)}`, space, from: first, to: ended, contested: false, reports: [report("neighbor_table"), report("nd")] });
  }
  if (plan.before) {
    bindings.push({ ip: v4 + plan.before, space, from: first, to: moved, contested: false, reports: [report("arp_sweep", first, moved)] });
  }

  const heard: Service[] = (plan.heard?.(ip, label) ?? []).map((s, i) => ({
    key: `svc_${index}_${i}`,
    port: s.port,
    transport: s.transport ?? "tcp",
    protocol: s.protocol,
    source: "passive",
    data: s.data,
    noLogin: false,
    fields: Object.entries(s.fields).map(([filter, value]) => ({ filter, value })),
    firstSeen: i === 0 ? first : ago(plan.first * 0.7),
    lastSeen: last,
  }));

  const answers = (plan.answers ?? []).map((a, i) => probed(a, `svc_${index}_a${i}`, ip, now, ago(plan.first * 0.2), ago(plan.last + 40 * minute)));
  if (plan.proxy === "caddy") {
    const page = answers.find((s) => s.port === 443)!;
    page.passedOn = true;
    page.data += "\r\nVia: 1.1 Caddy";
    page.askedAs = `${label}.example.com`;
    const site = (name: string, title: string | undefined, more: Partial<WebSite> = {}): WebSite => ({
      name: `${name}.example.com`, secure: true, status: 200, title, certificateExpires: new Date(now + 61 * day), certificateForAnother: false, alsoAt: [], ...more,
    });
    page.sites = [
      { ...site(label!, page.page?.title), alsoAt: [{ ip: v4 + 251 }] },
      site("wiki", "Handbook, start page"),
      site("files", "Sign in"),
      site("tickets", undefined, { status: 302, leadsTo: "https://sso.example.com/login" }),
      site("builds", undefined, { status: 502 }),
      site("status", "All systems", { certificateExpires: new Date(now - 3 * day) }),
      site("cameras", undefined, { status: 401 }),
      site("old-intranet", "Intranet", { certificateForAnother: true }),
      ...["chat", "forms", "print", "surveys"].map((name) => site(name, undefined, { status: 502, noSite: true })),
    ];
    page.otherSites = page.sites.filter((s) => !s.noSite).length - 1;
    page.fields.push(...page.sites.map(({ name }) => ({ filter: "http.host", value: name })));
  }
  const services = [...heard, ...answers];

  const hostnames: Device["hostnames"] = [];
  if (plan.name) {
    hostnames.push({ name: plan.name, primary: true, reports: [plan.dhcp ? report("dhcp") : report("rdns")] });
    if (plan.local) hostnames.push({ name: `${label}.local`, primary: false, reports: [report("mdns")] });
    if (plan.known) hostnames.push({ name: `${label}.${plan.place}.example.com`, primary: false, reports: [report("rdns")] });
  }

  const timeline: TimelineEntry[] = [{ kind: "appeared", at: first }, { kind: "address_gained", at: first, ip: v4 + (plan.before ?? plan.host), space }];
  if (plan.before) {
    timeline.push({ kind: "address_lost", at: moved, ip: v4 + plan.before, space }, { kind: "address_gained", at: moved, ip, space });
  }
  for (const s of heard) {
    timeline.push({ kind: "service_started", at: s.firstSeen, protocol: s.protocol, port: s.port, transport: s.transport, label: s.fields.find((f) => f.filter.endsWith(".name"))?.value });
  }
  for (const s of answers) {
    timeline.push({ kind: "service_started", at: s.firstSeen, protocol: s.protocol, port: s.port, transport: s.transport, label: s.product });
  }
  if (plan.name === "tank") {
    timeline.push(
      { at: ago(3 * hour), ip, kind: "page_changed", before: screens.nasBefore.url, port: 443, from: { title: "Tamarind Station", app: "Tamarind Station", login: false }, to: { title: "Tamarind Station – Sign in", app: "Tamarind Station", login: true } },
      { kind: "hostname_changed", at: ago(210 * day), from: "tamarind-0a", to: "tank" },
      { kind: "vulnerable", at: ago(23 * day), worst: [{ id: "CVE-2999-10001", severity: "critical", software: ["nginx 1.24.0"] }, { id: "CVE-2999-10003", severity: "high", software: ["nginx 1.24.0"] }], total: 3 },
      { kind: "exploited", at: ago(22 * day), worst: [{ id: "CVE-2999-10001", severity: "critical", software: ["nginx 1.24.0"] }], total: 1 },
      { kind: "service_ended", at: ago(12 * day), protocol: "", port: 873, transport: "tcp", silent: true },
      { kind: "service_ended", at: ago(33 * day), protocol: "mdns", port: 548, transport: "tcp", label: "tank" },
      { kind: "went_stale", at: ago(61 * day), unwatchedBy: [] },
      { kind: "returned", at: ago(60 * day), since: ago(62 * day) },
      { kind: "edited", at: ago(209 * day), by: "sam", fields: ["tags", "notes"] },
      { kind: "merged", at: ago(300 * day), other: "dev_0f3a" },
    );
  }
  if (plan.contested) timeline.push({ kind: "address_contested", at: ago(50 * minute), ip, space, others: [{ id: "dev_33", name: "spare-pi" }], gateways: [] });
  if (ended) timeline.push({ kind: "went_stale", at: ago(plan.last - 2 * hour), unwatchedBy: plan.unwatchedBy ? [{ id: `eye_${plan.unwatchedBy}`, name: plan.unwatchedBy }] : [] });
  if (hidden) timeline.push({ kind: "retired", at: hidden });
  // Somebody has made a rule for the lab's instruments.
  const given = services.some((s) => s.port === 5025) ? [{ tag: "instrument", ruleId: "tag_rule_1", query: "port:5025", since: first, declined: false, missed: 0 }] : [];
  timeline.reverse(); // so that of several things at once, the first to happen comes last
  timeline.sort((a, b) => b.at.getTime() - a.at.getTime());

  return {
    id: `dev_${hex(index)}`,
    // As the server does with a name that says nothing about which device it is.
    name: plan.name && /^(Pixel-|Galaxy-|iPhone$|iPad$|android$)/.test(plan.name) ? `${plan.name} \u00b7${mac.slice(-8)}` : plan.name,
    status,
    site: sites[plan.place]!,
    firstSeen: first,
    lastSeen: last,
    hidden,
    visitorSince: visitor ? ago(Math.min(plan.first, visitorsMarked)) : undefined,
    remembered: plan.remembered === undefined ? undefined : ago(plan.remembered),
    deletable: true,
    edits: { name: "", tags: plan.tags ?? [], notes: plan.notes ?? "", known: plan.known ?? false, type: "", maker: "", model: "", system: "", virtual: "", reverseProxy: "" },
    ruleTags: [...ruleTagsOf(services, now), ...given.map((g) => g.tag)].toSorted(),
    automaticTags: given,
    kind: kindOf(services, plan.dhcp),
    facts: { ...(plan.says ? says(ago(plan.last), ...plan.says) : runs(services, plan.dhcp, ago(plan.last), plan.name === "ws-maple")), virtual: plan.virtual && virtualOn(...plan.virtual, ago(plan.last)), reverseProxy: plan.proxy === "haproxy" ? haproxy(ago(plan.last)) : plan.proxy === "caddy" ? caddy(ago(plan.last)) : undefined },
    macs: status === "provisional" ? [] : [{ mac, vendor: plan.vendor, partBy: plan.partOnly ? plan.vendor : undefined, probably: plan.probably, randomized: plan.randomized ?? false, reports: [report("arp_sweep")] }],
    bindings,
    hostnames,
    dhcp: plan.dhcp
      ? [
          ...(plan.name ? [{ filter: "dhcp.hostname", value: label }] : []),
          ...(plan.dhcp.vendorClass ? [{ filter: "dhcp.vendor_class", value: plan.dhcp.vendorClass }] : []),
          { filter: "dhcp.fingerprint", value: plan.dhcp.fingerprint },
        ]
      : [],
    services,
    // The switches add these.
    locations: [],
    polled: false,
    isNew: isNew({ firstSeen: first, status: plan.status ?? "active", visitorSince: visitor ? first : undefined }),
    unwatchedBy: plan.unwatchedBy ? [{ id: `eye_${plan.unwatchedBy}`, name: plan.unwatchedBy }] : [],
    notWatched: missed === undefined ? undefined : { since: ago(missed), watchers: [{ who: eye, offline: true }] },
    disputes: plan.disputed ? [{ ip, space, hasIt: true, other: { id: "dev_33", name: "spare-pi" }, gateway: false, eye, otherEye: { id: "eye_eye-annex", name: "eye-annex" }, since: ago(3 * hour) }] : [],
    speaksForOthers: plan.answers4 ? [{ how: "answers", mac, eye, where: "192.0.2.0/24", addresses: plan.answers4, last: ago(20 * minute) }] : [],
    timeline,
  };
}

/** What there's too much of in a full sample. */
function crowd(): Blueprint[] {
  const age = (i: number) => (20 + ((i * 37) % 700)) * day;
  const seen = (i: number) => (i % 13 === 5 ? { last: (8 + (i % 9)) * day, status: "stale" as const } : { last: (1 + ((i * 7) % 55)) * minute });
  const silent = Array.from({ length: 54 }, (_, i): Probed => ({ port: 7000 + i * 11, protocol: "", data: "" }));
  const worker: Blueprint = {
    // 67 characters, which is about as long as names get.
    name: "inventory-reconciliation-worker-07.warehouse-operations.example.com", vendor: "International Consolidated Networking Equipment Manufacturing Company", place: "office", host: 9, v6: true,
    tags: ["production", "do-not-restart-before-the-quarter-ends", "finance", "critical"], known: true, first: 700 * day, last: minute, dhcp: linux, notes: "Everything stops without it.",
    answers: [openssh("worker-07", "9.2p1", "Debian-2+deb12u3", "Debian"), web(80, { title: "Reconciliation of the warehouse's inventory with the books, for all branches and all years since the move", product: "nginx", version: "1.24.0", cpe: "f5:nginx" }), smb("WORKER-07", "Samba 4.17"), redis, ...silent],
  };
  const points = Array.from({ length: 12 }, (_, i): Blueprint => ({ name: `ap-floor-${i + 1}`, vendor: "Northgate Networks", place: "office", host: 206 + i, tags: ["network"], known: true, first: 300 * day, last: minute, dhcp: { vendorClass: "northgate-ap", fingerprint: "1,3,6,12,15,43" } }));
  const servers = Array.from({ length: 60 }, (_, i): Blueprint => ({
    name: `srv-${["app", "db", "web", "queue", "build"][i % 5]}-${String(1 + Math.floor(i / 5)).padStart(2, "0")}`, vendor: "Corvid Systems", place: "office", host: 140 + i, tags: ["server"], virtual: i % 3 === 0 ? ["proxmox", "address"] : undefined, proxy: i === 2 ? "haproxy" : i === 7 ? "caddy" : undefined, known: i % 11 !== 0, first: age(i), ...seen(i), dhcp: linux,
    answers: [openssh(`srv-${i}`, i % 4 === 0 ? "9.2p1" : "9.6p1", "", "Debian"), ...(i % 5 === 2 ? [web(443, { title: "Intranet", product: "nginx", version: i % 2 ? "1.26.1" : "1.24.0", cpe: "f5:nginx", tls: signed(`srv-${i}`, 10 + i * 9) })] : []), ...(i === 2 ? [web(8404, { title: "Statistics Report for HAProxy" })] : [])],
  }));
  const elsewhere = branches.flatMap(({ site }, b) =>
    Array.from({ length: 24 + ((b * 29) % 90) }, (_, i): Blueprint => {
      const n = String(i + 1).padStart(2, "0");
      const [short, at] = [site.name.toLowerCase().slice(0, 4), { place: site.id, host: 1 + ((i * 7 + b) % 250), first: age(i + b * 50), ...seen(i + b), known: i % 9 !== 0 }];
      if (i % 6 === 0) return { ...at, name: `${short}-phone-${n}`, vendor: "Meridian Telecom", dhcp: { vendorClass: "Meridian M7 SIP 5.9.2", fingerprint: "1,3,6,7,12,15,42,66,150,159,160" } };
      if (i % 11 === 3) return { ...at, name: `${short}-prn-${n}`, vendor: "Brightleaf Imaging", dhcp: embedded, local: true, heard: printer(`Printer ${n}`, "Brightleaf M480"), answers: printerPages("Brightleaf M480") };
      if (i % 11 === 7) return { ...at, name: `${short}-cam-${n}`, vendor: "Osprey Vision", dhcp: embedded, local: true, heard: camera(`Camera ${n}`), answers: cameraPages(`Camera ${n}`) };
      // At one of them, a DNS server gives everybody the same end.
      return { ...at, name: `${short}-ws-${n}${site.name === "Dunfell" ? ".dunfell.example.com" : ""}`, vendor: "Corvid Systems", dhcp: windows, heard: workstation(`${short}-ws-${n}`), answers: i % 4 === 1 ? undefined : [smb(`${short}-ws-${n}`.toUpperCase(), "Windows 11")] };
    }),
  );
  return [worker, ...points, ...servers, ...elsewhere];
}

export function sampleDevices(now: number, full = false): SampleDevice[] {
  return sharingKeys([...blueprints, ...(full ? crowd() : []), ...hiddenOnes].map((plan, i) => build(plan, i + 1, now)));
}

/** Says of every SSH host key how many others have it. The office's access points came with the same one. */
function sharingKeys(devices: SampleDevice[]): SampleDevice[] {
  const shown = devices.flatMap(({ id, services }) => services.map((service) => ({ id, service, at: service.fields.findIndex((f) => f.filter === "ssh.fingerprint") }))).filter(({ at }) => at >= 0);
  for (const all of Map.groupBy(shown, ({ service, at }) => service.fields[at]!.value).values()) {
    const others = new Set(all.map(({ id }) => id)).size - 1;
    for (const { service, at } of all) {
      service.fields.splice(at + 1, 0, { filter: "ssh.shared", value: String(others > 0) });
      if (others > 0) service.sameKey = others;
    }
  }
  return devices;
}
