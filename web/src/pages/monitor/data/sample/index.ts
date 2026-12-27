import { Code, ConnectError } from "@connectrpc/connect";
import { sampleDevices } from "../../../search/data/sample/devices";
import { createSampleApi } from "../../../search/data/sample";
import type { SearchApi } from "../../../search/data/types";
import { sampleRules } from "./rules";
import type { Channel, ChannelSettings, Delivery, Event, EventDetail, EventFilter, MonitorApi, Named, Notifications, Subscription, Trigger } from "../types";

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

const pageSize = 25;

const types = [
  "device.new",
  "device.returned",
  "device.stale",
  "device.ip_changed",
  "device.ip_conflict",
  "gateway.new",
  "device.conflict",
  "device.hostname_changed",
  "device.classified",
  "device.whose_changed",
  "signin.guessing",
  "device.moved",
  "device.vlan_changed",
  "device.new_on_port",
  "dhcp.rogue_server",
  "dhcp.network_full",
  "dhcp.network_freed",
  "service.opened",
  "service.closed",
  "service.uncommon",
  "service.database_open",
  "service.cert_changed",
  "service.cert_expiring",
  "service.page_changed",
  "service.site_changed",
  "service.hostkey_changed",
  "vuln.new",
  "vuln.kev",
  "vuln.named",
  "vuln.epss",
  "rule.matched",
  "rule.failing",
  "rule.works_again",
  "device.updated",
  "device.merged",
  "device.retired",
  "notification.failed",
  "eye.offline",
  "eye.online",
];

interface Options {
  now?: number;
  empty?: boolean;
  full?: boolean;
  /** It can try every TCP port. */
  everyPort?: boolean;
  /** Where the saved searches are that alert rules go by. */
  search?: SearchApi;
}

const fits = (e: Event, { type, types: some = [], siteId, deviceId, from, until, hideBaseline }: EventFilter) =>
  (!type || e.type === type) && (some.length === 0 || some.includes(e.type)) && (!siteId || e.site?.id === siteId) && (!deviceId || e.device?.id === deviceId) && (!from || e.at >= from) && (!until || e.at < until) && !(hideBaseline && e.baseline);

/** Events that go with the sample devices: what their timelines say, and a few more. */
export function createSampleMonitor({ now = Date.now(), empty = false, full = false, everyPort = false, search = createSampleApi(now, empty, full) }: Options = {}): MonitorApi {
  const events = empty ? [] : [...(everyPort ? sampleRounds(now) : []), ...sampleEvents(now, full)].toSorted((a, b) => b.at.getTime() - a.at.getTime());
  const { channels, triggers, deliveries } = sampleAlerts(now, empty);
  if (everyPort) triggers.splice(triggers.findIndex((t) => t.id === "page_changed") + 1, 0, { id: "every_port", name: "Scanning every port has stopped", perDevice: false, to: [] });
  let made = 0;

  const refuse = (message: string, code = Code.InvalidArgument) => new ConnectError(message, code);
  function find(id: string): Channel {
    const channel = channels.find((c) => c.id === id);
    if (!channel) throw refuse("there's no such channel", Code.NotFound);
    return channel;
  }
  function check({ name, target }: ChannelSettings, id?: string) {
    if (channels.some((c) => c.id !== id && c.settings.name.toLowerCase() === name.toLowerCase())) {
      throw refuse(`there's already a channel called ${name}`, Code.AlreadyExists);
    }
    if (target.kind === "matrix" && target.rooms.some((room) => !room.startsWith("!"))) {
      throw refuse("a room has to be given by its ID, such as !abcdef:example.com. It's in the room's advanced settings");
    }
  }

  return {
    ...sampleRules({ now, empty, search, triggers }),
    async events(filter, cursor = "0") {
      const found = events.filter((e) => fits(e, filter));
      const end = Number(cursor) + (filter.atOnce ?? pageSize);
      return { events: found.slice(Number(cursor), end), next: end < found.length ? String(end) : undefined, types: everyPort ? [...types, ...roundTypes] : types };
    },

    countEvents: async (filter, { from, seconds, count }) => {
      const counts = Array.from({ length: count }, () => 0);
      for (const e of events) {
        const step = Math.floor((e.at.getTime() - from.getTime()) / 1000 / seconds);
        if (step in counts && fits(e, { ...filter, from: undefined, until: undefined })) counts[step]!++;
      }
      return counts;
    },

    notifications: async () => structuredClone({ channels, triggers }),
    async createChannel(settings, secret) {
      check(settings);
      const channel: Channel = { id: `channel_new-${++made}`, settings, hasSecret: secret !== "", lastError: "", warnings: [] };
      channels.push(channel);
      channels.sort((a, b) => a.settings.name.localeCompare(b.settings.name));
      return structuredClone(channel);
    },
    async updateChannel(id, settings, secret) {
      const channel = find(id);
      check(settings, id);
      Object.assign(channel, { settings, hasSecret: channel.hasSecret || Boolean(secret) });
      return structuredClone(channel);
    },
    async deleteChannel(id) {
      channels.splice(channels.indexOf(find(id)), 1);
      for (const one of triggers) one.to = one.to.filter((s) => s.channelId !== id);
    },
    async testChannel(id) {
      const channel = find(id);
      const broken = channel.failingSince !== undefined;
      if (!broken) channel.lastDelivered = new Date();
      return [
        {
          alertId: "test",
          channel: { id, name: channel.settings.name },
          target: "",
          title: "Test message",
          digest: false,
          state: broken ? "waiting" : "delivered",
          created: new Date(),
          attempts: 1,
          statusCode: broken ? 502 : 200,
          error: broken ? channel.lastError : "",
        },
      ];
    },
    async subscribe(trigger, to) {
      triggers.find((t) => t.id === trigger)!.to = structuredClone(to);
    },
    async deliveries({ state, channelId }, cursor = "0") {
      const found = deliveries.filter((d) => (!state || d.state === state) && (!channelId || d.channel.id === channelId));
      const end = Number(cursor) + pageSize;
      return { deliveries: structuredClone(found.slice(Number(cursor), end)), next: end < found.length ? String(end) : undefined };
    },
    async retry({ alertId, channel, target }) {
      const failed = deliveries.find((d) => d.alertId === alertId && d.channel.id === channel.id && d.target === target);
      if (failed?.state !== "failed") throw refuse("there's no such delivery", Code.NotFound);
      Object.assign(failed, { state: "waiting", attempts: 0, error: "", statusCode: 0, next: new Date() });
    },
  };
}

const roundTypes = ["worker.shut_out", "range.rounds_stopped", "device.rounds_off"];

/** What can go wrong while every port is tried. */
function sampleRounds(now: number): Event[] {
  const worker = { id: "worker_office", name: "worker-office" };
  const [plug] = sampleDevices(now).filter((d) => d.name === "cam-dock-2");
  const office = plug?.site;
  return [
    { id: "round_1", type: "worker.shut_out", at: new Date(now - 14 * minute), baseline: false, detail: { kind: "shut_out", worker, devices: 3, since: new Date(now - 24.2 * hour) } },
    { id: "round_2", type: "range.rounds_stopped", at: new Date(now - 3.2 * hour), baseline: false, site: office, detail: { kind: "rounds_stopped", cidr: "192.0.2.0/24", worker, devices: 3, until: new Date(now + 20.8 * hour) } },
    { id: "round_3", type: "device.rounds_off", at: new Date(now - 5.5 * hour), baseline: false, device: plug && { id: plug.id, name: plug.name ?? "" }, site: office, detail: { kind: "rounds_off", usualScans: false, times: 1, until: new Date(now + 18.5 * hour) } },
  ];
}

function sampleAlerts(now: number, empty: boolean): Notifications & { deliveries: Delivery[] } {
  const ago = (ms: number) => new Date(now - ms);
  const triggers = (to: Record<string, Subscription[]>): Trigger[] => [
    { id: "new_device", name: "New device", perDevice: true, to: to.new_device ?? [] },
    { id: "device_gone", name: "Device not seen any more", perDevice: true, to: [] },
    { id: "ip_changed", name: "IP address changed", perDevice: true, to: [] },
    { id: "ip_conflict", name: "IP address conflict", perDevice: false, to: to.ip_conflict ?? [] },
    { id: "mac_conflict", name: "MAC address in several networks", perDevice: false, to: [] },
    { id: "hostname_changed", name: "Hostname changed", perDevice: true, to: [] },
    { id: "mac_moved", name: "Device moved", perDevice: true, hasRoaming: true, to: to.mac_moved ?? [] },
    { id: "vlan_changed", name: "VLAN changed", perDevice: true, to: [] },
    { id: "new_on_port", name: "New device on a port", perDevice: true, hasPorts: true, to: to.new_on_port ?? [] },
    { id: "password_guessing", name: "Password guessing", perDevice: false, to: to.password_guessing ?? [] },
    { id: "switch_on_port", name: "Another switch on a port", perDevice: false, to: to.switch_on_port ?? [] },
    { id: "dhcp_full", name: "DHCP network nearly full", perDevice: false, to: to.dhcp_full ?? [] },
    { id: "rogue_dhcp", name: "Unknown DHCP server", perDevice: false, to: to.rogue_dhcp ?? [] },
    { id: "new_service", name: "New service", perDevice: false, to: [] },
    { id: "service_gone", name: "Service gone", perDevice: false, to: [] },
    { id: "cert_changed", name: "Certificate changed", perDevice: false, to: [] },
    { id: "cert_expiring", name: "Certificate expiring", perDevice: false, to: to.cert_expiring ?? [] },
    { id: "page_changed", name: "Web page changed", perDevice: false, to: to.page_changed ?? [] },
    { id: "ssh_hostkey_changed", name: "SSH host key changed", perDevice: false, to: to.ssh_hostkey_changed ?? [] },
    { id: "open_database", name: "Open database", perDevice: false, to: to.open_database ?? [] },
    { id: "uncommon", name: "Uncommon port", perDevice: false, to: [] },
    { id: "kev_match", name: "Exploited vulnerability", perDevice: false, to: [] },
    { id: "kev_named", name: "Exploited vulnerability, not confirmed", perDevice: false, to: [] },
  ];
  if (empty) return { channels: [], triggers: triggers({}), deliveries: [] };
  const channels: Channel[] = [
    {
      id: "channel_mail",
      settings: {
        name: "Front desk",
        enabled: true,
        target: { kind: "email", host: "mail.example.com", port: 465, security: "tls", username: "panoptes", from: "Panoptes <panoptes@example.com>", recipients: ["desk@example.com", "sam@example.com"] },
      },
      hasSecret: true,
      lastDelivered: ago(26 * minute),
      lastError: "",
      warnings: [],
    },
    {
      id: "channel_room",
      settings: { name: "Network room", enabled: true, target: { kind: "matrix", rooms: ["!kitchen:example.com"], allowedUsers: ["@sam:example.com", "@robin:example.com"] } },
      hasSecret: false,
      lastDelivered: ago(51 * minute),
      lastError: "",
      warnings: ["@kit:example.com is in the room, and isn't one of those who can read the alerts"],
    },
    {
      id: "channel_hook",
      settings: { name: "On call", enabled: true, target: { kind: "webhook", url: "https://hooks.example.com/panoptes", plainHttp: false } },
      hasSecret: true,
      lastDelivered: ago(2 * day),
      failingSince: ago(5 * hour),
      lastError: "the answer was 502 Bad Gateway",
      warnings: [],
    },
  ];
  const [mail, room, hook] = channels.map((c) => c.id) as [string, string, string];
  return {
    channels,
    triggers: triggers({
      new_device: [
        { channelId: room, randomized: "digest" },
        { channelId: mail, siteIds: ["site_office"], randomized: "ignore" },
      ],
      ip_conflict: [
        { channelId: hook, randomized: "digest" },
        { channelId: room, randomized: "digest" },
      ],
      new_on_port: [{ channelId: room, randomized: "alert", ports: [{ switchId: "dev_sw_office", port: "Gi1/0/2" }, { switchId: "dev_sw_warehouse", port: "" }] }],
      cert_expiring: [{ channelId: mail, randomized: "digest" }],
      ssh_hostkey_changed: [{ channelId: hook, randomized: "digest" }],
      open_database: [{ channelId: hook, randomized: "digest" }],
      password_guessing: [
        { channelId: hook, randomized: "digest" },
        { channelId: room, randomized: "digest" },
        { channelId: mail, randomized: "digest" },
      ],
      dhcp_full: [
        { channelId: hook, randomized: "digest" },
        { channelId: room, randomized: "digest" },
        { channelId: mail, randomized: "digest" },
      ],
      rogue_dhcp: [
        { channelId: hook, randomized: "digest" },
        { channelId: room, randomized: "digest" },
      ],
    }),
    deliveries: sent(ago, { mail, room, hook }),
  };
}

function sampleEvents(now: number, full: boolean): Event[] {
  const out: Omit<Event, "id">[] = [];
  const main: Named = { id: "aspace_main", name: "main" };
  const devices = sampleDevices(now, full);
  for (const device of devices) {
    const about = { baseline: false, device: { id: device.id, name: device.name ?? device.bindings[0]?.ip ?? "" }, site: device.site };
    const add = (type: string, at: Date, detail?: EventDetail) => out.push({ ...about, type, at, detail });
    let lost: { ip: string; at: number } | undefined;
    for (const entry of device.timeline.toReversed()) {
      switch (entry.kind) {
        case "appeared":
          // The oldest devices were there when the eyes started.
          out.push({ ...about, type: "device.new", at: entry.at, ...(device.visitorSince ? { baseline: true, quietBecause: "visitor" as const } : now - entry.at.getTime() > 300 * day && { baseline: true, quietBecause: "first_look" as const }) });
          break;
        case "went_stale":
          add("device.stale", entry.at, { kind: "stale", lastSeen: new Date(entry.at.getTime() - day), unwatchedBy: entry.unwatchedBy });
          break;
        case "returned":
          add("device.returned", entry.at, { kind: "returned", since: entry.since });
          break;
        case "address_lost":
          lost = { ip: entry.ip, at: entry.at.getTime() };
          break;
        case "address_gained":
          if (lost && !entry.ip.includes(":")) add("device.ip_changed", entry.at, { kind: "ip_changed", from: lost.ip, to: entry.ip, space: entry.space });
          break;
        case "address_contested":
          add("device.ip_conflict", entry.at, { kind: "ip_conflict", ip: entry.ip, space: entry.space, others: entry.others, gateways: entry.gateways, polled: entry.polled });
          break;
        case "hostname_changed":
          add("device.hostname_changed", entry.at, { kind: "hostname_changed", from: entry.from, to: entry.to });
          break;
        case "moved":
        case "vlan_changed":
        case "new_on_port":
          add(`device.${entry.kind}`, entry.at, { kind: "moved", move: entry.move });
          break;
        case "edited":
          add("device.updated", entry.at, { kind: "edited", by: entry.by, fields: entry.fields });
          break;
        case "merged":
          add("device.merged", entry.at, { kind: "merged", other: entry.other });
          break;
        case "retired":
          add("device.retired", entry.at);
      }
    }
  }
  out.push({
    type: "dhcp.rogue_server",
    at: new Date(now - 26 * minute),
    baseline: false,
    site: { id: "site_office", name: "Office" },
    detail: { kind: "rogue_dhcp", server: "192.0.2.66", eye: { id: "eye_eye-office", name: "eye-office" }, interface: "vlan10", cidr: "192.0.2.0/24", allowed: false },
  });
  out.push({
    type: "notification.failed",
    at: new Date(now - 5 * hour),
    baseline: false,
    detail: { kind: "notification_failed", channel: { id: "channel_hook", name: "On call" }, error: "the answer was 502 Bad Gateway" },
  });
  const noisy = { id: "rule_anything", name: "Anything new" };
  out.push(
    {
      type: "rule.failing",
      at: new Date(now - 28 * hour),
      baseline: false,
      detail: { kind: "rule_trouble", rules: [{ rule: noisy, problem: "the search finds more than 10000 devices; make it narrower" }] },
    },
    { type: "rule.works_again", at: new Date(now - 26 * hour), baseline: false, detail: { kind: "rule_trouble", rules: [{ rule: noisy, problem: "" }] } },
  );
  const warehouse = { baseline: false, site: { id: "site_warehouse", name: "Warehouse" } };
  const eyes: Named[] = [{ id: "eye_eye-warehouse", name: "eye-warehouse" }];
  const lastHeard = new Date(now - 31 * hour);
  out.push(
    { ...warehouse, type: "eye.offline", at: new Date(now - 31 * hour + 5 * minute), detail: { kind: "eyes", eyes, lastHeard, wholeSite: true, stillOffline: [] } },
    { ...warehouse, type: "eye.online", at: new Date(now - 30 * hour), detail: { kind: "eyes", eyes, lastHeard, wholeSite: false, stillOffline: [] } },
  );
  const [tank] = devices.filter((d) => d.name === "tank");
  const [bench] = devices.filter((d) => d.name === "bench-pi");
  const [camera] = devices.filter((d) => d.name === "cam-dock-2");
  const happened = (ago: number, of: typeof tank, type: string, detail: EventDetail) =>
    of && out.push({ type, at: new Date(now - ago), baseline: false, device: { id: of.id, name: of.name ?? "" }, site: of.site, detail });
  const at = (ip: string, port: number, protocol: string) => ({ ip, space: main, port, transport: "tcp", protocol });
  happened(31 * minute, bench, "service.closed", { kind: "service", place: { ...at("192.0.2.52", 8080, ""), silent: true } });
  out.push({ type: "signin.guessing", at: new Date(now - 9 * minute), baseline: false, detail: { kind: "guessing", mac: "02:00:5e:00:53:c4", names: 11, account: "", devices: 0, at: "ap-parking", wifi: "Staff" } });
  out.push({ type: "dhcp.network_full", at: new Date(now - 48 * hour), baseline: false, site: tank?.site, detail: { kind: "dhcp_network", network: "192.0.2.0/24", taken: 91, all: 100, rangeId: "range_office" } });
  const vrrp = { protocol: "vrrp", group: 10, mac: "00:00:5e:00:01:0a" };
  out.push({ type: "gateway.new", at: new Date(now - 2.4 * hour), baseline: false, site: tank?.site, detail: { kind: "gateway", ip: "192.0.2.254", space: main, gateway: vrrp, eye: { id: "eye_eye-office", name: "eye-office" }, interface: "vlan10", saidBy: "00:00:5e:00:53:01", pluggedIn: { device: { id: "dev_sw_office", name: "sw-office" }, port: "Gi1/0/1" } } });
  // It has been put right since, so nothing needs a look any more.
  happened(29 * hour, bench, "device.ip_conflict", { kind: "ip_conflict", ip: "192.0.2.254", space: main, others: [], gateways: [vrrp] });
  // Newer rules recognized several devices at once.
  devices.filter((d) => ["WAP", "media device", "printer"].includes(d.kind.type) && d.status === "active").forEach((d, i) => happened(73 * minute + i * 9_000, d, "device.classified", { kind: "classified", from: "", to: d.kind.type }));
  happened(47 * minute, bench, "service.opened", { kind: "service", place: at("192.0.2.52", 6379, "") });
  happened(47 * minute, bench, "service.database_open", { kind: "service", place: at("192.0.2.52", 6379, "redis") });
  happened(3 * hour, tank, "service.page_changed", { ip: "192.0.2.10", kind: "page_changed", port: 443, from: { title: "Tamarind Station", app: "Tamarind Station", login: false }, to: { title: "Tamarind Station – Sign in", app: "Tamarind Station", login: true } });
  happened(9 * hour, bench, "service.hostkey_changed", {
    kind: "hostkey_changed",
    place: at("192.0.2.52", 22, "ssh"),
    from: "SHA256:uQ3m0dXbW2y5rP8sKc1VjTnZ4hLgE7aFi9oBqRtMxYk",
    to: "SHA256:Zk7pWv2NfJ4cHq9sLxT1mDgRb6yEoUa3iKtQ8rBnV5w",
  });
  const port = (name: string) => ({ device: { id: "dev_sw_office", name: "sw-office" }, port: name });
  happened(5 * hour, bench, "device.new_on_port", { kind: "moved", move: { to: port("Gi1/0/31"), toVlan: 10, roamed: false } });
  happened(6 * hour, camera, "device.classified", { kind: "classified", from: "", to: "webcam" });
  happened(6.2 * hour, tank, "device.whose_changed", { kind: "whose", ownership: "unknown", before: "unknown", account: "EXAMPLE\\sam", accountBefore: "EXAMPLE\\lee" });
  happened(6.5 * hour, tank, "device.updated", { kind: "edited", by: "sam", fields: ["type"] });
  happened(6.5 * hour, tank, "device.classified", { kind: "classified", from: "general purpose", to: "storage-misc" });
  happened(8 * hour, tank, "vuln.new", {
    kind: "vulnerabilities",
    worst: [{ id: "CVE-2999-10001", severity: "critical", epss: 0.21, software: ["nginx 1.24.0"] }, { id: "CVE-2999-10002", severity: "medium", software: ["OpenSSH 9.6p1"] }],
    total: 5,
  });
  happened(7 * hour, tank, "vuln.kev", { kind: "vulnerabilities", worst: [{ id: "CVE-2999-10001", severity: "critical", epss: 0.21, software: ["nginx 1.24.0"] }], total: 1 });
  happened(20 * hour, tank, "service.cert_expiring", { kind: "cert_expiring", place: at("192.0.2.10", 443, "http"), name: "tank.example.net", expires: new Date(now + 13 * day) });
  happened(3 * day, camera, "rule.matched", {
    kind: "rule_matched",
    rule: { id: "rule_expiring", name: "Certificates to renew" },
    matches: camera ? [{ device: { id: camera.id, name: "cam-dock-2" }, ip: "198.51.100.42", service: { port: 443, transport: "tcp", protocol: "http" } }] : [],
    total: 1,
  });
  out.push({
    type: "device.ip_changed",
    at: new Date(now - 3 * hour),
    baseline: false,
    device: tank && { id: tank.id, name: "tank" },
    site: tank?.site,
    detail: { kind: "ip_changed", from: "192.0.2.48", to: "192.0.2.10", space: main },
  });
  return out.sort((a, b) => b.at.getTime() - a.at.getTime()).map((e, i) => ({ ...e, id: `event_${i}` }));
}

/** What went out lately: to the room and the mailboxes without trouble, and to the webhook until it broke. */
function sent(ago: (ms: number) => Date, { mail, room, hook }: Record<"mail" | "room" | "hook", string>): Delivery[] {
  const names = { [mail]: "Front desk", [room]: "Network room", [hook]: "On call" };
  const one = (alertId: string, title: string, id: string, ms: number, more: Partial<Delivery> = {}): Delivery => ({
    alertId,
    channel: { id, name: names[id]! },
    target: id === room ? "!kitchen:example.com" : "",
    title,
    digest: false,
    state: "delivered",
    created: ago(ms),
    attempts: 1,
    statusCode: id === mail ? 250 : 200,
    error: "",
    ...more,
  });
  const broken = { attempts: 14, statusCode: 502, error: "the answer was 502 Bad Gateway" };
  return [
    one("a9", "Unknown DHCP server: 192.0.2.66", hook, 26 * minute, { ...broken, state: "waiting", attempts: 3, next: ago(-9 * minute) }),
    one("a9", "Unknown DHCP server: 192.0.2.66", room, 26 * minute),
    one("a8", "IP address conflict: 192.0.2.52", hook, 50 * minute, { ...broken, state: "waiting", attempts: 5, next: ago(-14 * minute) }),
    one("a8", "IP address conflict: 192.0.2.52", room, 50 * minute),
    one("a7", "New device: 203.0.113.80", mail, hour, { target: "desk@example.com" }),
    one("a7", "New device: 203.0.113.80", mail, hour, { target: "sam@example.com" }),
    one("a6", "3 new devices with randomized addresses", room, 20 * hour, { digest: true }),
    one("a5", "IP address conflict: 192.0.2.52", hook, 29 * hour, { ...broken, state: "failed" }),
    one("a5", "IP address conflict: 192.0.2.52", room, 29 * hour),
    one("a4", "New device: cam-aisle-7", mail, 3 * day, { state: "cancelled", target: "kit@example.com", attempts: 0, statusCode: 0 }),
    one("a3", "61 devices found at Office for the first time", room, 9 * day, { digest: true }),
    one("a2", "New device: scale-4.dc.example.net", room, 11 * day),
  ];
}
