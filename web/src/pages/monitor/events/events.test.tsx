import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import type { Event, EventFilter, EventPage, Steps } from "../data/types";
import { renderMonitor } from "../testing";

const office = { id: "site_office", name: "Office" };
const tank = { id: "dev_02", name: "tank" };
const main = { id: "a1", name: "main" };
const now = new Date();

/** Shows these events, and remembers what was asked for. */
function showing(events: Partial<Event>[], more: Partial<EventPage> = {}) {
  const asked: { filter: EventFilter; cursor?: string }[] = [];
  const all = events.map((e, i): Event => ({ id: `e${i}`, type: "device.new", at: now, baseline: false, ...e }));
  const api = {
    async events(filter: EventFilter, cursor?: string): Promise<EventPage> {
      // The page asks for the urgent ones too, to count them.
      if (filter.types) return { events: all.filter((e) => filter.types!.includes(e.type)), types: [] };
      asked.push({ filter, cursor });
      return { events: all, types: ["device.new", "dhcp.rogue_server"], ...more };
    },
  };
  return { api, asked };
}

/** What today's events say. */
async function rows() {
  const today = await screen.findByRole("region", { name: "Today" });
  return within(today).getAllByRole("listitem").map((li) => `${li.querySelector(".log__who")!.textContent}: ${li.querySelector("p")!.textContent!.trim()}`);
}

test("one line gives the site and the total when several switches retire together", async () => {
  const { api } = showing([
    { type: "gear.question", site: { id: "shop", name: "Workshop" }, detail: { kind: "gear", network: "Workshop", cause: "retired", gear: [{ address: "192.0.2.45", name: "North", why: "" }], total: 12, why: "after 14 days without a sign", help: "" } },
  ]);
  renderMonitor("/monitor/events", { api });
  expect(await rows()).toEqual(["Network gear: Panoptes took 12 devices out of service after 14 days without a sign"]);
});

test("/monitor leads to the events", async () => {
  const app = renderMonitor("/monitor");
  await screen.findByRole("heading", { level: 1, name: /events? since midnight$/ });
  expect(app.location()).toBe("/monitor/events");
});

test("every kind of event is a sentence", async () => {
  const at = new Date(2026, 0, 5, 12, 30);
  const hoursAgo = (n: number) => new Date(Date.now() - n * 3_600_000);
  const [north, south] = [{ id: "eye_n", name: "eye-north" }, { id: "eye_s", name: "" }];
  const overrun = { kind: "overrun", of: "new_devices", eye: north, interface: "", everywhere: false, refused: 0, early: false } as const;
  const web = { ip: "192.0.2.5", space: main, port: 443, transport: "tcp", protocol: "http" };
  const rule = { id: "rule_1", name: "Open doors" };
  const port = (name: string) => ({ device: { id: "sw", name: "sw-1" }, port: name });
  const cve = (id: string, severity: string) => ({ id, severity, software: ["OpenSSH 9.6p1"] });
  const ssh = (device: typeof tank) => ({ device, ip: "192.0.2.5", service: { port: 22, transport: "tcp", protocol: "ssh" } });
  const { api } = showing([
    { type: "device.new", device: tank },
    { type: "device.returned", device: tank, detail: { kind: "returned", since: at } },
    { type: "device.new", device: tank, detail: { kind: "joined", visitorSince: at } },
    { type: "device.stale", device: tank, detail: { kind: "stale", lastSeen: hoursAgo(3), unwatchedBy: [] } },
    { type: "device.stale", device: tank, detail: { kind: "stale", lastSeen: hoursAgo(3), unwatchedBy: [north] } },
    { type: "device.ip_changed", device: tank, detail: { kind: "ip_changed", from: "192.0.2.4", to: "192.0.2.5", space: main } },
    { type: "device.ip_changed", device: tank, detail: { kind: "ip_changed", from: "", to: "192.0.2.5", space: main } },
    { type: "device.ip_conflict", device: tank, detail: { kind: "ip_conflict", ip: "192.0.2.5", space: main, others: [{ id: "dev_9", name: "" }], gateways: [] } },
    { type: "device.ip_conflict", device: tank, detail: { kind: "ip_conflict", ip: "192.0.2.1", space: main, others: [], gateways: [], polled: { id: "c", name: "core-1" } } },
    { type: "gateway.new", detail: { kind: "gateway", ip: "192.0.2.254", space: main, gateway: { protocol: "vrrp", group: 10, mac: "00:00:5e:00:01:0a" }, eye: north, interface: "vlan10", saidBy: "00:00:5e:00:53:01", pluggedIn: port("Gi1/0/1") } },
    { type: "gateway.new", device: tank, detail: { kind: "gateway", ip: "192.0.2.253", space: main, gateway: { protocol: "hsrp", group: 5, mac: "00:00:0c:07:ac:05" }, eye: north, interface: "", saidBy: "00:00:5e:00:53:02" } },
    { type: "eye.last_watch", detail: { kind: "last_watch", eye: north, reason: "silent", left: at, devices: 1 } },
    { type: "eye.last_watch", detail: { kind: "last_watch", eye: north, reason: "revoked", left: at, devices: 0 } },
    { type: "eye.disagreement", detail: { kind: "disagreement", eyes: [north, { id: "eye_w", name: "eye-west" }], addresses: 2, names: 1, ip: "192.0.2.9", devices: [tank, { id: "x", name: "printer" }], since: at } },
    { type: "switch.claims_host", device: { id: "sw", name: "sw-1" }, detail: { kind: "claimed_host", interface: "Vlan10", mac: "00:00:5e:00:53:02", device: tank, pluggedIn: port("Gi1/0/2") } },
    { type: "device.hostname_changed", device: tank, detail: { kind: "hostname_changed", from: "nas", to: "tank" } },
    { type: "device.hostname_changed", device: tank, detail: { kind: "hostname_changed", from: "nas", to: "" } },
    {
      type: "dhcp.rogue_server",
      detail: { kind: "rogue_dhcp", server: "192.0.2.66", eye: { id: "e", name: "eye-office" }, interface: "vlan10", cidr: "192.0.2.0/24", allowed: false },
    },
    { type: "dhcp.rogue_server", detail: { kind: "rogue_dhcp", server: "0001000a", eye: { id: "e", name: "eye-office" }, interface: "vlan10", cidr: "", allowed: true } },
    { type: "device.conflict", device: tank, detail: { kind: "mac_conflict", mac: "00:00:5e:00:53:01", spaces: [main, { id: "a2", name: "lab" }] } },
    { type: "device.updated", device: tank, detail: { kind: "edited", by: "sam", fields: ["tags", "known"] } },
    { type: "device.updated", device: tank, detail: { kind: "edited", fields: ["type"] } },
    { type: "device.updated", device: tank },
    { type: "device.classified", device: tank, detail: { kind: "classified", from: "", to: "storage-misc" } },
    { type: "device.classified", device: tank, detail: { kind: "classified", from: "printer", to: "storage-misc" } },
    { type: "device.classified", device: tank, detail: { kind: "classified", from: "printer", to: "" } },
    { type: "device.whose_changed", device: tank, detail: { kind: "whose", ownership: "personal", before: "unknown", account: "EXAMPLE\\sam", accountBefore: "" } },
    { type: "device.whose_changed", device: tank, detail: { kind: "whose", ownership: "company", before: "company", account: "EXAMPLE\\sam", accountBefore: "EXAMPLE\\lee" } },
    { type: "device.merged", device: tank, detail: { kind: "merged", other: "dev_7" } },
    { type: "device.retired", device: tank },
    { type: "notification.failed", detail: { kind: "notification_failed", channel: { id: "c", name: "On call" }, error: "the answer was 502" } },
    { type: "eye.offline", site: office, detail: { kind: "eyes", eyes: [north], lastHeard: hoursAgo(3), wholeSite: true, stillOffline: [] } },
    { type: "eye.offline", detail: { kind: "eyes", eyes: [north, south], wholeSite: false, stillOffline: [] } },
    { type: "eye.online", site: office, detail: { kind: "eyes", eyes: [north], wholeSite: false, stillOffline: [south] } },
    { type: "eye.unapproved", site: office, detail: { kind: "eyes", eyes: [north], wholeSite: false, stillOffline: [] } },
    { type: "eye.copied", site: office, detail: { kind: "eyes", eyes: [north], wholeSite: false, stillOffline: [] } },
    { type: "eye.elsewhere", site: office, detail: { kind: "eyes", eyes: [north], wholeSite: false, stillOffline: [] } },
    { type: "eye.back", site: office, detail: { kind: "eyes", eyes: [north], wholeSite: false, stillOffline: [] } },
    { type: "eye.overrun", site: office, detail: { ...overrun, interface: "vlan30", refused: 1200 } },
    { type: "eye.overrun", site: office, detail: { ...overrun, device: { id: "sw1", name: "core" }, refused: 1 } },
    { type: "eye.overrun", site: office, detail: { ...overrun, interface: "vlan30", early: true } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "overheard", interface: "vlan30", loudest: { mac: "00:00:5e:00:53:0b", percent: 97 } } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "overheard", early: true } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "overheard", early: true, everywhere: true } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "new_addresses", interface: "vlan30", refused: 300, loudest: { mac: "00:00:5e:00:53:0b", percent: 2 } } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "new_addresses", interface: "vlan30", refused: 300, loudest: { mac: "00:00:5e:00:53:0b", percent: 97 } } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "changes", changes: { count: 504_000, hosts: 254 } } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "sent" } },
    { type: "eye.overrun", site: office, detail: { ...overrun, of: "sent", early: true } },
    { type: "bus.filling", detail: { kind: "bus", stream: "OBS", percent: 75, subject: "", attempts: 0 } },
    { type: "bus.set_aside", detail: { kind: "bus", stream: "OBS", percent: 0, subject: "obs.acme.hq.east.snapshot", attempts: 3 } },
    { type: "bus.unguarded", detail: { kind: "guard", lastLooked: hoursAgo(3) } },
    { type: "bus.unguarded", detail: { kind: "guard" } },
    { type: "bus.guarded" },
    { type: "worker.unguarded", detail: { kind: "worker_guard", worker: { id: "w1", name: "scanner" }, problem: "the table is gone", since: hoursAgo(1) } },
    { type: "worker.guarded", detail: { kind: "worker_guard", worker: { id: "w1", name: "scanner" }, problem: "" } },
    { type: "worker.shut_out", detail: { kind: "shut_out", worker: { id: "w1", name: "scanner" }, devices: 3, since: hoursAgo(25) } },
    { type: "range.rounds_stopped", site: office, detail: { kind: "rounds_stopped", cidr: "192.0.2.0/24", worker: { id: "w1", name: "scanner" }, devices: 3, until: hoursAgo(-24) } },
    { type: "range.rounds_stopped", detail: { kind: "rounds_stopped", cidr: "", worker: { id: "w1", name: "scanner" }, devices: 4, until: hoursAgo(-24) } },
    { type: "range.rounds_stopped", site: office, detail: { kind: "rounds_stopped", cidr: "192.0.2.0/24", worker: { id: "", name: "" }, devices: 4 } },
    { type: "dhcp.network_full", site: office, detail: { kind: "dhcp_network", network: "192.0.2.0/24", taken: 219, all: 243, rangeId: "office" } },
    { type: "dhcp.network_freed", detail: { kind: "dhcp_network", network: "192.0.2.0/24", taken: 100, all: 243, rangeId: "" } },
    { type: "device.rounds_off", device: tank, detail: { kind: "rounds_off", usualScans: false, times: 1, until: hoursAgo(-24) } },
    { type: "device.rounds_off", device: tank, detail: { kind: "rounds_off", usualScans: false, times: 1 } },
    { type: "device.rounds_off", device: tank, detail: { kind: "rounds_off", usualScans: false, times: 3 } },
    { type: "device.rounds_off", device: tank, detail: { kind: "rounds_off", usualScans: true, times: 0 } },
    { type: "switch.unread", detail: { kind: "unread", switch: { id: "core", name: "core" }, why: "two devices have its address", help: "give one of them another", since: hoursAgo(1) } },
    { type: "gear.question", detail: { kind: "gear", network: "192.0.2.0/24", cause: "refused", gear: [{ address: "192.0.2.7", name: "attic", why: "" }], total: 1, why: "it has refused every login of the network", help: "check the passphrases" } },
    { type: "signin.guessing", device: tank, detail: { kind: "guessing", mac: "00:00:5e:00:53:01", names: 11, account: "", devices: 0, at: "ap-lobby", wifi: "Staff" } },
    { type: "signin.guessing", detail: { kind: "guessing", mac: "00:00:5e:00:53:01", names: 11, account: "", devices: 0, at: "", wifi: "" } },
    { type: "signin.guessing", detail: { kind: "guessing", mac: "", names: 11, account: "", devices: 0, at: "", wifi: "" } },
    { type: "signin.guessing", detail: { kind: "guessing", mac: "", names: 0, account: "EXAMPLE\\sam", devices: 12, at: "ap-lobby", wifi: "Staff" } },
    { type: "switch.port_errors", device: { id: "sw", name: "sw-1" }, detail: { kind: "port_errors", switch: { id: "core", name: "core" }, ports: [{ port: "Gi1/0/7", errors: 12345, damaged: 9000, since: hoursAgo(3) }], total: 3 } },
    { type: "switch.port_errors", detail: { kind: "port_errors", switch: { id: "core", name: "core" }, ports: [{ port: "Gi1/0/7", errors: 400, damaged: 400, since: hoursAgo(3) }], total: 1 } },
    { type: "switch.power_short", detail: { kind: "port_power", switch: { id: "core", name: "core" }, units: [{ unit: 1, used: 700, capacity: 740 }], ports: [], total: 0 } },
    { type: "switch.power_refused", detail: { kind: "port_power", switch: { id: "core", name: "core" }, units: [], ports: ["Gi1/0/2", "Gi1/0/4"], total: 3 } },
    { type: "switch.read_again", detail: { kind: "unread", switch: { id: "core", name: "core" }, why: "", help: "" } },
    { type: "device.single_unread", device: tank, detail: { kind: "unread", why: "the SNMP login was refused", help: "" } },
    { type: "device.single_read_again", device: tank },
    { type: "rule.failing", detail: { kind: "rule_trouble", rules: [{ rule: { id: "r1", name: "Telnet" }, problem: "the search takes too long" }] } },
    { type: "rule.failing", detail: { kind: "rule_trouble", rules: ["Telnet", "FTP", "Guests"].map((name) => ({ rule: { id: name, name }, problem: "the search takes too long" })) } },
    { type: "rule.works_again", detail: { kind: "rule_trouble", rules: [{ rule: { id: "r1", name: "Telnet" }, problem: "" }] } },
    { type: "rule.works_again", detail: { kind: "rule_trouble", rules: ["Telnet", "FTP"].map((name) => ({ rule: { id: name, name }, problem: "" })) } },
    { type: "bus.suspended", site: office, detail: { kind: "suspended", eye: north, until: hoursAgo(1), messages: 60000, bytes: 7_500_000 } },
    { type: "bus.suspended", site: office, detail: { kind: "suspended", eye: north, until: hoursAgo(1), messages: 100, bytes: 0, heartbeats: true } },
    { type: "bus.suspended", detail: { kind: "suspended", worker: { id: "w1", name: "scanner" }, until: hoursAgo(1), messages: 60000, bytes: 7_500_000 } },
    { type: "bus.suspended", site: office, detail: { kind: "suspended", eye: north, until: hoursAgo(1), messages: 0, bytes: 0, otherName: true } },
    {
      type: "disk.filling",
      detail: { kind: "disk", holds: ["database", "messages"], percent: 60, urgent: false, daysLeft: 9, fastest: "history", loudEyes: [] },
    },
    { type: "disk.filling", detail: { kind: "disk", holds: ["search"], percent: 92, urgent: true, fastest: "", loudEyes: [north] } },
    { type: "disk.freed", detail: { kind: "disk", holds: ["search"], percent: 40, urgent: false, fastest: "", loudEyes: [] } },
    { type: "deletion.announced", detail: { kind: "old_devices", devices: 312, at: new Date(Date.UTC(2031, 2, 5, 12)) } },
    { type: "deletion.done", detail: { kind: "old_devices", devices: 1, at: new Date(Date.UTC(2031, 2, 5)) } },
    { type: "search.unreliable", detail: { kind: "search_trouble", problem: "", devices: 4000, missing: 120, old: 1, extra: 7, again: 2 } },
    { type: "search.unreliable", detail: { kind: "search_trouble", problem: "there's no search index", devices: 0, missing: 0, old: 0, extra: 0, again: 0 } },
    { type: "search.reliable" },
    { type: "service.opened", device: tank, detail: { kind: "service", place: { ...web, protocol: "" } } },
    { type: "service.closed", device: tank, detail: { kind: "service", place: { ...web, protocol: "" } } },
    { type: "service.closed", device: tank, detail: { kind: "service", place: { ...web, protocol: "", silent: true } } },
    { type: "service.uncommon", device: tank, detail: { kind: "service", place: { ...web, port: 8443 } } },
    { type: "service.database_open", device: tank, detail: { kind: "service", place: { ...web, port: 6379, protocol: "redis" } } },
    { type: "service.painted", device: tank, detail: { kind: "service", place: web } },
    { type: "service.cert_changed", device: tank, detail: { kind: "cert_changed", place: web, from: "a.example", to: "b.example" } },
    { type: "service.cert_changed", device: tank, detail: { kind: "cert_changed", place: web, from: "", to: "b.example" } },
    { type: "service.cert_changed", device: tank, detail: { kind: "cert_changed", place: web, from: "a.example", to: "" } },
    { type: "service.cert_changed", device: tank, detail: { kind: "cert_changed", place: web, from: "a.example", to: "a.example" } },
    { type: "service.cert_expiring", device: tank, detail: { kind: "cert_expiring", place: web, name: "a.example" } },
    { type: "service.cert_expiring", device: tank, detail: { kind: "cert_expiring", place: web, name: "" } },
    { type: "service.page_changed", device: tank, detail: { kind: "page_changed", passedOn: true, ip: "192.0.2.10", port: 443, from: { title: "Home", app: "Gitea", login: true }, to: { title: "Home", app: "Forgejo", login: false } } },
    { type: "service.site_changed", device: tank, detail: { kind: "site_changed", ip: "192.0.2.10", port: 443, name: "wiki.example.com", title: "Wiki", gone: false } },
    { type: "service.hostkey_changed", device: tank, detail: { kind: "hostkey_changed", place: { ...web, port: 22 }, from: "SHA256:old", to: "SHA256:new" } },
    { type: "rule.matched", device: tank, detail: { kind: "rule_matched", rule, matches: [{ device: tank, ip: "192.0.2.5", reading: { label: "Power", value: "On battery", observed: new Date(0), restored: new Date(60000) } }], total: 1 } },
    { type: "rule.matched", detail: { kind: "rule_matched", rule, matches: [ssh(tank), ssh({ id: "dev_9", name: "" })], total: 2 } },
    { type: "rule.matched", detail: { kind: "rule_matched", rule, matches: [ssh(tank)], total: 1201 } },
    { type: "vuln.new", device: tank, detail: { kind: "vulnerabilities", worst: [cve("CVE-2020-0001", "critical"), cve("CVE-2020-0002", "")], total: 2 } },
    { type: "vuln.kev", device: tank, detail: { kind: "vulnerabilities", worst: [cve("CVE-2020-0001", "high")], total: 1001 } },
    { type: "vuln.named", device: tank, detail: { kind: "vulnerabilities", worst: [cve("CVE-2020-0001", "high")], total: 1 } },
    { type: "vuln.epss", device: tank, detail: { kind: "vulnerabilities", worst: [{ ...cve("CVE-2020-0001", "high"), epss: 0.874, software: [] }], total: 1 } },
    { type: "device.moved", device: tank, detail: { kind: "moved", move: { from: port("Gi1"), to: port("Gi2"), toVlan: 30, roamed: false } } },
    { type: "device.moved", device: tank, detail: { kind: "moved", move: { from: port("Gi1"), to: port("Gi2"), roamed: true } } },
    { type: "device.vlan_changed", device: tank, detail: { kind: "moved", move: { fromVlan: 1, to: port("Gi2"), toVlan: 30, roamed: false } } },
    { type: "device.new_on_port", device: tank, detail: { kind: "moved", move: { to: port("Gi2"), roamed: false } } },
    { type: "switch.on_port", device: { id: "sw", name: "sw-1" }, detail: { kind: "switch_on_port", port: port("Gi2"), byCrowd: false, wasType: "general purpose" } },
    { type: "switch.on_port", device: { id: "sw", name: "sw-1" }, detail: { kind: "switch_on_port", port: port("Gi2"), byCrowd: true, wasType: "WAP" } },
    { type: "switch.on_port", device: { id: "sw", name: "sw-1" }, detail: { kind: "switch_on_port", port: port("Gi2"), byCrowd: false, wasType: "" } },
    { type: "switch.on_port", device: { id: "sw", name: "sw-1" }, detail: { kind: "switch_on_port", port: port("Gi2"), byCrowd: false, computer: true } },
    { type: "switch.on_port", device: { id: "sw", name: "sw-1" }, detail: { kind: "switch_on_port", port: port("Gi2"), byCrowd: false, wasType: "printer", leadsTo: { id: "sw-9", name: "sw-attic" } } },
    { type: "switch.on_port", device: { id: "sw", name: "sw-1" }, detail: { kind: "switch_on_port", port: port("Gi2"), byCrowd: false, leadsTo: { id: "sw-9", name: "sw-attic" }, unasked: true } },
    { type: "printer.on_fire", device: tank },
    { type: "network.on_fire" },
  ]);
  renderMonitor("/monitor/events", { api });
  const all = await rows();
  const joined = /^tank: New Is in a network that isn't for visitors\. It had been a visitor since January 5/;
  const sentences = all.filter((s) => !joined.test(s));
  expect(all.length - sentences.length, all.slice(0, 5).join("; ")).toBe(1);
  expect(sentences[1]).toMatch(/^tank: Is back, after being away since January 5/);
  expect(sentences.filter((_, i) => i !== 1)).toEqual([
    "tank: New Seen for the first time",
    "tank: Isn't seen any more. Last seen 3 hours ago",
    "tank: Nobody looks for it any more since eye-north left. Last seen 3 hours ago",
    "tank: Went from 192.0.2.4 to 192.0.2.5",
    "tank: Got the address 192.0.2.5",
    "192.0.2.5: Is used by two devices: tank and a device without a name",
    "192.0.2.1: Is the address of core-1, a switch or router, and tank uses it too. If that's no mistake, somebody may be reading everybody's traffic",
    "192.0.2.254: New Is a virtual gateway that nobody had seen before, VRRP group 10. Heard on vlan10 of eye-north, announced by 00:00:5e:00:53:01 on Gi1/0/1 of sw-1",
    "192.0.2.253: New Is a virtual gateway that nobody had seen before, HSRP group 5. Seen by eye-north, announced by tank",
    "eye-north: Hasn't been heard for too long, and nothing else watches there. Nobody looks for 1 device any more",
    "eye-north: Was shut out, and nothing else watches there",
    "eye-north and eye-west: Contradict each other about 2 addresses and the name of 1 device, such as 192.0.2.9, where they see tank and printer",
    "sw-1: Says that the MAC address of tank is its own, 00:00:5e:00:53:02 on Vlan10. That device is on Gi1/0/2 of sw-1",
    "tank: Changed its name from nas to tank",
    "tank: Lost its name, nas",
    "192.0.2.66: Is an unknown DHCP server on 192.0.2.0/24. Heard on vlan10 of eye-office",
    "0001000a: Was an unknown DHCP server, and somebody has said since that it belongs there. Heard on vlan10 of eye-office",
    "tank: Has a MAC address that's in several networks: 00:00:5e:00:53:01 is in main and lab",
    "tank: sam edited its tags and whether it's supposed to be there",
    "tank: Somebody edited what kind of device it is",
    "tank: What's known about it was put right",
    "tank: It's known now what kind of device it is: storage",
    "tank: Is a different kind of device now: storage, and not printer",
    "tank: It isn't known any more what kind of device it is. It was this kind: printer",
    "tank: It turned out to be personal. It belongs to EXAMPLE\\sam",
    "tank: EXAMPLE\\sam mainly uses it now, and not EXAMPLE\\lee",
    "tank: Turned out to be the same device as dev_7",
    "tank: Hidden, because nobody had seen it for a while",
    "On call: Didn't get an alert: the answer was 502",
    "eye-north: Went offline, so nothing is watching Office any more. The last sign of life was 3 hours ago",
    "eye-north and an eye without a name: Went offline",
    "eye-north: Came back. an eye without a name is still offline",
    "eye-north: Got new keys without an administrator's token, so it gets no logins of switches",
    "eye-north: Two machines use its keys: somebody has copied its machine, or stolen them",
    "eye-north: Is on a different network. Device readings are paused",
    "eye-north: Is back on its original network",
    "eye-north: Reports too many new devices on vlan30, so 1,200 were left out by then",
    "eye-north: Reports too many new devices on core, so 1 was left out by then",
    "eye-north: Reports more new devices than usual on vlan30. The next ones wait longer for a first scan",
    "eye-north: Hears far too much on vlan30, about 97% of it from 00:00:5e:00:53:0b. What it overhears there is ignored for a while",
    "eye-north: Hears unusually much on one of its networks. Nothing is ignored so far",
    "eye-north: Hears unusually much on all of its networks together. Nothing is ignored so far",
    "eye-north: Reports more new addresses of known devices on vlan30 than there's room for, so 300 were left out by then",
    "eye-north: Reports more new addresses of known devices on vlan30 than there's room for, so 300 were left out by then, about 97% of them from 00:00:5e:00:53:0b",
    "eye-north: Reports 504,000 changes in a day, for about 254 hosts",
    "eye-north: Sends far too much. What it sends is ignored for a while",
    "eye-north: Sends unusually much. Nothing is ignored so far",
    "Stream OBS: Is filling up: it's 75% full, because its reader can't keep up or has stopped",
    "Stream OBS: Put a message aside, because work on it failed 3 times: obs.acme.hq.east.snapshot. What it was about is missing",
    "The message bus: Nobody looks for floods. The last look was 3 hours ago",
    "The message bus: Nobody looks for floods. Nobody ever has",
    "The message bus: Somebody looks for floods again",
    "scanner: May reach every network that its host does, because the table is gone",
    "scanner: Is held back by its host's firewall guard again",
    expect.stringMatching(/^scanner: Seems to be shut out: every port that was open on 3 devices has refused it since .+\. Look for its address in your firewall$/),
    expect.stringMatching(/^192\.0\.2\.0\/24: 3 devices stopped answering within a day while scanner scanned all of their ports, so that stops there until .+\. Check that they work$/),
    expect.stringMatching(/^Several networks: 4 devices stopped answering/),
    "192.0.2.0/24: 4 devices stopped answering while a worker scanned all of their ports, so only the usual ones are scanned until an administrator allows it again",
    "192.0.2.0/24: DHCP is nearly out of addresses here: 219 of 243 are taken",
    "192.0.2.0/24: DHCP has addresses again here: 100 of 243 are taken",
    expect.stringMatching(/^tank: Stopped answering while all of its ports were being scanned, so the other ports are left alone until .+\. Check that it works$/),
    "tank: Stopped answering while all of its ports were being scanned, and was still silent in the next usual scan. Check that it works",
    "tank: Stopped answering 3 times now while all of its ports were being scanned. Check that it works",
    "tank: Stopped answering in three usual scans in a row. Check that it works",
    "core: Isn't read now, because two devices have its address",
    "attic: It has refused every login of the network",
    "tank: Somebody may be guessing here: 11 names or more were refused within an hour. See them",
    "00:00:5e:00:53:01: Somebody may be guessing here: 11 names or more were refused within an hour. See them",
    "A deleted device: Somebody may be guessing here: 11 names or more were refused within an hour",
    "EXAMPLE\\sam: Somebody may be guessing this password: it was refused on 12 devices within an hour. See them",
    expect.stringMatching(/^sw-1: Has many errors on port Gi1\/0\/7 and 2 other ports: 12,345 errors since .+, 9,000 from damaged frames$/),
    expect.stringMatching(/^core: Has many errors on port Gi1\/0\/7: 400 errors since .+, from damaged frames$/),
    "core: Gives 700 of 740 W",
    "core: Refuses power on ports Gi1/0/2, Gi1/0/4 and 1 more",
    "core: Is read again",
    "tank: Hasn't been read over SNMP: the SNMP login was refused",
    "tank: Is read over SNMP again",
    "Telnet: Has stopped working: the search takes too long",
    "3 alert rules: Have stopped working: Telnet, FTP, and Guests",
    "Telnet: Works again",
    "2 alert rules: Work again: Telnet and FTP",
    "eye-north: Was shut out for flooding the message bus. It sent 60,000 messages and 7 MB a second. It's let in again after a while",
    "eye-north: Was shut out for flooding the message bus. It sent 100 heartbeats a second. It's let in again after a while",
    "scanner: Was shut out for flooding the message bus. It sent 60,000 messages and 7 MB a second. It's let in again after a while",
    "eye-north: Was shut out for logging in to the message bus under another name. It's let in again after a while",
    "The disk with the database, and messages on their way: Is filling up: it's at 60%, and at this pace, there's no room left in 9 days. What grows fastest is the history in the database",
    "The disk with the search index: Is nearly full: it's at 92%. Far more than usual came from eye-north",
    "The disk with the search index: Has room again: it's 40% full",
    "312 old devices: Will be deleted for good from March 5, 2031 on. Whatever has a name, a tag or a note, or is marked as known, stays",
    "1 old device: Was deleted for good on March 5, 2031",
    "The search: Had devices wrong, and is being put right. Of 4,000 devices, 120 were missing, 1 was out of date, and 7 were in it although they're gone. 2 of them had been put right a day before",
    "Searches: Don't work, because there's no search index. Alert rules that go by a search find nothing meanwhile",
    "The search: Is all right again",
    "tank: Opened port 443/tcp at 192.0.2.5",
    "tank: Closed port 443/tcp at 192.0.2.5",
    "tank: Stopped answering on port 443/tcp at 192.0.2.5, maybe filtered",
    "tank: Answers on port 8443/tcp at 192.0.2.5, which isn't a common one for Web",
    "tank: Its Redis on port 6379/tcp at 192.0.2.5 answers without a password",
    "tank: service.painted: port 443/tcp at 192.0.2.5",
    "tank: Its certificate on port 443/tcp was replaced. It was for a.example, and is for b.example now",
    "tank: Its certificate on port 443/tcp was replaced. It's for b.example now",
    "tank: Its certificate on port 443/tcp was replaced. It was for a.example",
    "tank: Its certificate on port 443/tcp was replaced",
    "tank: Its certificate for a.example on port 443/tcp expires soon",
    "tank: Its certificate on port 443/tcp expires soon",
    "tank: The page at 192.0.2.10 on port 443 switched from Gitea to Forgejo. It no longer asks for a password. Passed on by this proxy",
    "tank: Has a new web site, wiki.example.com, “Wiki”, at 192.0.2.10 on port 443",
    "tank: Its SSH host key on port 22/tcp changed from SHA256:old to SHA256:new",
    "tank: Matches the rule Open doors, Power · On battery at 1970-01-01 00:00 UTC, power back at 1970-01-01 00:01 UTC",
    "2 devices: Match the rule Open doors: tank on port 22/tcp and a device without a name on port 22/tcp",
    "1,201 devices: Match the rule Open doors: tank on port 22/tcp and 1,200 more",
    "tank: Is likely affected by CVE-2020-0001 (critical) in OpenSSH 9.6p1 and CVE-2020-0002 in OpenSSH 9.6p1",
    "tank: Is likely affected by vulnerabilities that are exploited elsewhere: CVE-2020-0001 (high) in OpenSSH 9.6p1 and 1,000 more",
    "tank: May be affected by a vulnerability that's exploited elsewhere: CVE-2020-0001 (high) in OpenSSH 9.6p1",
    "tank: Is likely affected by a vulnerability that attackers are expected to use soon: CVE-2020-0001 (87% within 30 days)",
    "tank: Moved from Gi1 of sw-1 to Gi2 of sw-1, in VLAN 30",
    "tank: Moved from Gi1 of sw-1 to Gi2 of sw-1, most likely from one access point to another",
    "tank: Changed from VLAN 1 to VLAN 30 on Gi2 of sw-1",
    "tank: Showed up for the first time on Gi2 of sw-1",
    "sw-1: Has another switch on its port Gi2 now, where a computer was",
    "sw-1: Has something with many devices on its port Gi2 now, where an access point was",
    "sw-1: Has another switch on its port Gi2 now",
    "sw-1: Has a computer that forwards for others on its port Gi2 now",
    "sw-1: Seems to have the switch sw-attic on its port Gi2 now, where a printer was, but that switch doesn't confirm it",
    "sw-1: Seems to have the switch sw-attic on its port Gi2 now, but no eye has been able to read that switch since",
    "tank: printer.on_fire",
    ": network.on_fire",
  ]);
  expect(screen.getAllByRole("link", { name: "tank" })[0]!.getAttribute("href")).toBe("/device/dev_02");
});

test("events are grouped by day", async () => {
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 12);
  const { api } = showing([{ device: tank }, { device: tank, at: yesterday }, { device: tank, at: new Date(2020, 4, 6, 12) }]);
  renderMonitor("/monitor/events", { api });
  await screen.findByRole("heading", { name: "Today" });
  expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["Today", "Yesterday", "May 6, 2020"]);
});

describe("filters", () => {
  test("start without what was there from the beginning, and can include it", async () => {
    const user = userEvent.setup();
    const { api, asked } = showing([{ device: tank, baseline: true, quietBecause: "first_look" }]);
    const app = renderMonitor("/monitor/events", { api });
    await screen.findByText(/It was there when this network was first looked at$/);
    expect(asked[0]!.filter).toEqual({ hideBaseline: true });
    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.click(screen.getByLabelText("Include what wasn't news"));
    await waitFor(() => expect(asked.at(-1)!.filter.hideBaseline).toBe(false));
    expect(app.location()).toBe("/monitor/events?first=shown");
  });

  test("are in the address, so that a link has them", async () => {
    const { api, asked } = showing([{ device: tank }]);
    renderMonitor("/monitor/events?type=dhcp.rogue_server&site=site_office&since=24h", { api });
    await screen.findByRole("heading", { name: "Today" });
    const { type, siteId, from } = asked[0]!.filter;
    expect([type, siteId]).toEqual(["dhcp.rogue_server", "site_office"]);
    // It starts with a full hour, as the bars do.
    expect((Date.now() - from!.getTime()) / 3_600_000).toBeCloseTo(24.5, 0);
    expect(screen.getByLabelText<HTMLSelectElement>("What").selectedOptions[0]!.textContent).toBe("Unknown DHCP servers");
    expect((await screen.findByRole<HTMLOptionElement>("option", { name: "Office" })).selected).toBe(true);
  });

  test("the log can be about one device, from the first time it was seen", async () => {
    const user = userEvent.setup();
    const { api, asked } = showing([{ device: tank, site: office, baseline: true }]);
    const app = renderMonitor("/monitor/events?device=dev_02", { api });
    const about = (await screen.findByText(/^Only about/)).closest("p")!;
    await waitFor(() => expect(about.textContent).toContain("Only about tank."));
    expect(within(about).getByRole("link", { name: "tank" }).getAttribute("href")).toBe("/device/dev_02");
    expect(asked[0]!.filter).toMatchObject({ deviceId: "dev_02", hideBaseline: false });
    await user.click(screen.getByRole("button", { name: "Show every device" }));
    await waitFor(() => expect(asked.at(-1)!.filter).toMatchObject({ deviceId: undefined, hideBaseline: true }));
    expect(app.location()).toBe("/monitor/events");
  });

  test("a type that the server doesn't list stays chosen", async () => {
    const { api } = showing([]);
    renderMonitor("/monitor/events?type=service.opened", { api });
    await screen.findByRole("heading", { name: "No events match these filters" });
    expect(screen.getByLabelText<HTMLSelectElement>("What").value).toBe("service.opened");
    await userEvent.setup().click(screen.getByRole("button", { name: "Clear filters" }));
    await screen.findByRole("heading", { name: "No events yet" });
  });

  test("choosing one asks for that, and clicking a site narrows to it", async () => {
    const user = userEvent.setup();
    const { api, asked } = showing([{ device: tank, site: office }]);
    const app = renderMonitor("/monitor/events", { api });
    await screen.findByRole("heading", { name: "Today" });
    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.selectOptions(screen.getByLabelText("What"), "New devices");
    await user.click(await screen.findByRole("button", { name: "Office" }));
    expect(app.location()).toBe("/monitor/events?type=device.new&site=site_office");
    await waitFor(() => expect(asked.at(-1)!.filter).toMatchObject({ type: "device.new", siteId: "site_office" }));
    // There's only one site to see now.
    await waitFor(() => expect(screen.queryByRole("button", { name: "Office" })).toBeNull());
  });

  test("members choose from the sites in the log, without asking for the settings", async () => {
    const network = vi.fn();
    const { api } = showing([{ device: tank, site: office }]);
    const user = userEvent.setup();
    renderMonitor("/monitor/events", { api, settings: { network }, auth: fakeAuth({ signedIn: { role: "member" } }) });
    await user.click(await screen.findByRole("button", { name: "Filters" }));
    await screen.findByRole("option", { name: "Office" });
    // Rules are for administrators.
    expect(screen.queryByRole("link", { name: "Add a rule" })).toBeNull();
    expect(network).not.toHaveBeenCalled();
  });
});

describe("how many there were", () => {
  const today = (hours: number) => new Date(now.getFullYear(), now.getMonth(), now.getDate(), hours);
  /** So many events in each hour of a day. */
  const counting = (perHour: Record<number, number>, yesterday = 0) => ({
    countEvents: vi.fn(async (_: EventFilter, { from, count }: Steps) => Array.from({ length: count }, (_, i) => (from < today(0) ? (i === 9 ? yesterday : 0) : (perHour[i] ?? 0)))),
  });

  test("is the heading, with the day before", async () => {
    const user = userEvent.setup();
    const app = renderMonitor("/monitor/events", { api: { ...showing([{ device: tank }]).api, ...counting({ 0: 1, 8: 1_200 }, 22) } });
    await screen.findByRole("heading", { level: 1, name: "1,201 events since midnight" });
    expect(screen.getByRole("img", { name: "When it was. 12 AM: 1. 8 AM: 1,200" })).toBeTruthy();
    expect(screen.queryByText(/urgent/)).toBeNull();
    await user.click(await screen.findByRole("button", { name: "Yesterday, 22" }));
    await screen.findByRole("heading", { level: 1, name: "22 events yesterday" });
    expect(app.location()).toBe("/monitor/events?since=yesterday");
  });

  test("every kind of event says it if a proxy only passes something on", async () => {
    const worst = [{ id: "CVE-1", severity: "high", epss: 0.9, software: [], passedOn: true }];
    const page = { title: "Home", app: "", login: false };
    const place = { ip: "192.0.2.10", space: { id: "a1", name: "main" }, port: 9200, transport: "tcp", protocol: "elasticsearch", passedOn: true };
    const { api } = showing([
      { type: "service.page_changed", device: tank, detail: { kind: "page_changed", passedOn: true, ip: "192.0.2.10", port: 443, from: page, to: { ...page, title: "Files" } } },
      { type: "service.database_open", device: tank, detail: { kind: "service", place } },
      ...["vuln.new", "vuln.kev", "vuln.epss"].map((type) => ({ type, device: tank, detail: { kind: "vulnerabilities" as const, worst, total: 1 } })),
    ]);
    renderMonitor("/monitor/events", { api });
    const said = await rows();
    expect(said).toHaveLength(5);
    for (const one of said) expect(one).toMatch(/passed on by this proxy/i);
  });

  test("a proxy stays separate from the devices that are likely affected", async () => {
    const at = today(0);
    const entry = (device: typeof tank, passedOn: boolean) => ({ type: "vuln.kev", device, at, detail: { kind: "vulnerabilities" as const, worst: [{ id: "CVE-1", severity: "high", software: [], passedOn }], total: 1 } });
    const { api } = showing([entry(tank, false), entry({ id: "dev_3", name: "proxy" }, true)]);
    renderMonitor("/monitor/events", { api: { ...api, ...counting({ 0: 2 }) } });
    await screen.findByRole("heading", { level: 1, name: "2 events since midnight" });
    expect(await rows()).toEqual([
      "tank: Is likely affected by a vulnerability that's exploited elsewhere: CVE-1 (high)",
      "proxy: Software here or behind this proxy may have a vulnerability that's exploited elsewhere: CVE-1 (high) (passed on by this proxy)",
    ]);
  });


  test("counts what's urgent, and several with the same trouble as one", async () => {
    const at = today(0);
    const exploited = (device: typeof tank) => ({ type: "vuln.kev", device, at, detail: { kind: "vulnerabilities" as const, worst: [{ id: "CVE-1", severity: "high", software: [] }], total: 1 } });
    const { api } = showing([exploited(tank), { device: tank, at }, exploited({ id: "dev_3", name: "nas" })]);
    renderMonitor("/monitor/events", { api: { ...api, ...counting({ 0: 3 }) } });
    await screen.findByRole("heading", { level: 1, name: "2 events since midnight" });
    expect(screen.getByText("One is urgent.")).toBeTruthy();
    expect(screen.getByRole("img", { name: "When it was. 12 AM: 2, 1 urgent" })).toBeTruthy();
    expect(await rows()).toEqual(["2 devices: Are likely affected by vulnerabilities that are exploited elsewhere: tank and nas", "tank: New Seen for the first time"]);
    const [worst, other] = within(screen.getByRole("region", { name: "Today" })).getAllByRole("listitem");
    expect([worst!.className, other!.className]).toEqual(["log__urgent bleed", ""]);
  });

  test("one eye of several that goes offline isn't urgent, and the last one is", async () => {
    const off = (wholeSite: boolean) => ({ type: "eye.offline", detail: { kind: "eyes" as const, eyes: [{ id: "e", name: "north" }], wholeSite, stillOffline: [] } });
    renderMonitor("/monitor/events", { api: { ...showing([off(true), off(false)]).api, ...counting({ 0: 2 }) } });
    await screen.findByText("One is urgent.");
    expect(document.querySelectorAll(".log__urgent")).toHaveLength(1);
  });

  test("goes by the filters, and asks for nothing urgent if there can't be any", async () => {
    const countEvents = vi.fn(async (_: EventFilter, { count }: Steps) => Array.from({ length: count }, () => 1));
    const events = vi.fn(showing([{ device: tank }]).api.events);
    renderMonitor("/monitor/events?type=device.new&site=site_office&since=7d", { api: { events, countEvents } });
    await screen.findByRole("heading", { level: 1, name: "7 events in the last 7 days" });
    expect(countEvents.mock.calls[0]![0]).toMatchObject({ type: "device.new", siteId: "site_office", hideBaseline: true });
    expect(events.mock.calls.every(([filter]) => !filter.types)).toBe(true);
    // There's nothing to compare a week with.
    expect(screen.queryByRole("button", { name: /^Yesterday/ })).toBeNull();
  });

  test("the page works without it", async () => {
    renderMonitor("/monitor/events", { api: { ...showing([{ device: tank }]).api, countEvents: () => Promise.reject(new ConnectError("no", Code.Unimplemented)) } });
    await screen.findByRole("heading", { level: 1, name: "Events" });
    expect(await rows()).toHaveLength(1);
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("devices that were recognized", () => {
  const at = (seconds: number) => new Date(now.getTime() - seconds * 1000);
  const found = (n: number, type: string, seconds: number, more: Partial<Event> = {}): Partial<Event> => ({
    type: "device.classified", at: at(seconds), device: { id: `d${n}`, name: `d${n}` }, detail: { kind: "classified", from: "", to: type }, ...more,
  });

  test("are one line that says how many of each kind, and opens", async () => {
    const user = userEvent.setup();
    const types = ["storage-misc", "VoIP phone", "storage-misc", "webcam", "switch", "router", "printer", "VoIP phone", "storage-misc"];
    // Something else happened in between, and doesn't divide them.
    const others: Partial<Event>[] = [{ type: "device.new", device: tank, at: at(4) }];
    const { api } = showing([...types.map((type, i) => found(i, type, i)).toSpliced(4, 0, ...others)]);
    renderMonitor("/monitor/events", { api });
    expect(await rows()).toEqual(["9 devices: Were recognized: 3 storage devices, 2 desk phones, 1 camera, 1 switch, and 2 more", "tank: New Seen for the first time"]);
    const show = screen.getByRole("button", { name: "Show them : 9 devices" });
    await user.click(show);
    const all = await rows();
    expect(all).toHaveLength(11);
    expect(all.slice(1, 3)).toEqual(["d0: storage", "d1: desk phone"]);
    await user.click(screen.getByRole("button", { name: /^Hide them/ }));
    expect(await rows()).toHaveLength(2);
  });

  test("stay by themselves if they're only two, in their order", async () => {
    const { api } = showing([found(1, "webcam", 1), { type: "device.returned", device: tank, at: at(2), detail: undefined }, found(2, "webcam", 3)]);
    renderMonitor("/monitor/events", { api });
    expect((await rows()).map((r) => r.split(":")[0])).toEqual(["d1", "tank", "d2"]);
  });

  test("aren't one line with those that changed, or with what was no news", async () => {
    const changed = found(4, "webcam", 4, { detail: { kind: "classified", from: "printer", to: "webcam" } });
    const { api } = showing([found(1, "webcam", 1), found(2, "webcam", 2), found(3, "webcam", 3), changed, ...[5, 6, 7].map((n) => found(n, "webcam", n, { baseline: true, quietBecause: "first_look" }))]);
    renderMonitor("/monitor/events?first=shown", { api });
    expect(await rows()).toEqual([
      "3 devices: Were recognized: 3 cameras",
      "d4: Is a different kind of device now: camera, and not printer",
      "3 devices: Were recognized: 3 cameras. It was there when this network was first looked at",
    ]);
  });
});

test.each([
  ["first_look", "It was there when this network was first looked at"],
  ["first_scan", "The first scan of this device found it"],
  ["new_data", "Nothing changed on the device: the vulnerability became known"],
  ["new_rules", "Nothing changed on the device: versions are compared by better rules now"],
  ["visitor", "It's a visitor"],
  ["update", "It had been so before, and an update of Panoptes noticed it"],
  ["only_signed_in", "It has only signed in so far"],
  ["other_site", "Only the sites on it changed"],
  ["only_possible", "It isn't certain that the device has it"],
  [undefined, "It wasn't news"],
] as const)("what's no news says why: %s", async (quietBecause, why) => {
  const { api } = showing([{ device: tank, baseline: true, quietBecause }]);
  renderMonitor("/monitor/events?first=shown", { api });
  expect((await screen.findByText(/for the first time/)).textContent).toBe(`Was seen for the first time. ${why}`);
});

test("a device is only new for a day, and never if it was there from the start", async () => {
  const hours = (n: number) => new Date(now.getTime() - n * 3_600_000);
  const { api } = showing([{ device: tank, at: hours(0) }, { device: tank, at: hours(0), baseline: true }, { device: tank, at: hours(25) }]);
  renderMonitor("/monitor/events", { api });
  // Shortly after midnight, 25 hours ago was the day before yesterday. So this doesn't wait for a day.
  expect((await screen.findAllByText(/for the first time/)).map((p) => p.textContent)).toEqual(["New Seen for the first time", "Was seen for the first time. It wasn't news", "Was seen for the first time"]);
});

test("older events come on request", async () => {
  const user = userEvent.setup();
  const pages: Record<string, Partial<Event>[]> = { first: [{ id: "e1", device: tank }], c2: [{ id: "e2", device: { id: "dev_3", name: "older" } }] };
  renderMonitor("/monitor/events", {
    api: {
      events: async (_, cursor = "first") => ({
        events: pages[cursor]!.map((e) => ({ id: "", type: "device.new", at: now, baseline: false, ...e })),
        next: cursor === "first" ? "c2" : undefined,
        types: [],
      }),
    },
  });
  await user.click(await screen.findByRole("button", { name: "Show earlier events" }));
  await screen.findByRole("link", { name: "older" });
  expect(await rows()).toHaveLength(2);
  expect(screen.queryByRole("button", { name: "Show earlier events" })).toBeNull();
});

test("an empty log says when there will be something", async () => {
  const { api } = showing([]);
  renderMonitor("/monitor/events", { api });
  await screen.findByRole("heading", { name: "No events yet" });
  expect(screen.getByText(/once something changes after the first scan/)).toBeTruthy();
});

test("a failure can be tried again", async () => {
  const user = userEvent.setup();
  const { api } = showing([{ device: tank }]);
  let broken = true;
  const events = (filter: EventFilter) => (broken && !filter.types ? Promise.reject(new ConnectError("broken", Code.Internal)) : api.events(filter));
  renderMonitor("/monitor/events", { api: { events } });
  const again = await screen.findByRole("button", { name: "Try again" });
  broken = false;
  await user.click(again);
  await screen.findByRole("heading", { name: "Today" });
});

test("an editor says right there that a DHCP server belongs, and then it isn't urgent any more", async () => {
  const user = userEvent.setup();
  const detail = { kind: "rogue_dhcp" as const, server: "192.0.2.66", eye: { id: "e", name: "eye-office" }, interface: "vlan10", cidr: "" };
  let allowed = false;
  const events = async (filter: EventFilter) => showing([{ type: "dhcp.rogue_server", site: office, detail: { ...detail, allowed } }]).api.events(filter);
  const allowDhcpServer = vi.fn(async (_at: unknown, server: string) => {
    if (allowDhcpServer.mock.calls.length === 1) throw new ConnectError("there are 100 servers on this list already", Code.FailedPrecondition);
    allowed = true;
    return { server, allowed };
  });
  renderMonitor("/monitor/events", { api: { events }, settings: { allowDhcpServer }, auth: fakeAuth({ signedIn: { role: "member" } }) });
  const button = await screen.findByRole("button", { name: /^This server belongs here/ });
  expect(button.closest("li")!.className).toContain("log__urgent");
  await user.click(button);
  await screen.findByText(/^There are 100 servers on this list already/);
  await user.click(screen.getByRole("button", { name: /^This server belongs here/ }));
  await screen.findByText(/Was an unknown DHCP server, and somebody has said since that it belongs there/);
  expect(allowDhcpServer).toHaveBeenLastCalledWith({ eye: detail.eye, interface: "vlan10" }, "192.0.2.66");
  expect(document.querySelector(".log__urgent")).toBeNull();
  expect(screen.queryByRole("button", { name: /^This server belongs here/ })).toBeNull();
});

test("a viewer can't say that a DHCP server belongs somewhere", async () => {
  const { api } = showing([{ type: "dhcp.rogue_server", detail: { kind: "rogue_dhcp", server: "192.0.2.66", eye: { id: "e", name: "eye-office" }, interface: "vlan10", cidr: "", allowed: false } }]);
  renderMonitor("/monitor/events", { api, auth: fakeAuth({ signedIn: { role: "viewer" } }) });
  await screen.findByText(/Is an unknown DHCP server/);
  expect(screen.queryByRole("button", { name: /^This server belongs here/ })).toBeNull();
});

test("hostile names are only text", async () => {
  const evil = "<img src=x onerror=alert(1)>\u202e";
  const { api } = showing([
    { device: { id: "x", name: evil }, site: { id: "s", name: evil } },
    { type: "device.hostname_changed", device: tank, detail: { kind: "hostname_changed", from: evil, to: evil } },
    { type: "device.updated", device: tank, detail: { kind: "edited", by: evil, fields: [] } },
    { type: "device.classified", device: tank, detail: { kind: "classified", from: evil, to: evil } },
    { type: "device.whose_changed", device: tank, detail: { kind: "whose", ownership: "company", before: "", account: evil, accountBefore: evil } },
    { type: "signin.guessing", detail: { kind: "guessing", mac: "", names: 0, account: evil, devices: 12, at: evil, wifi: evil } },
    { type: "dhcp.rogue_server", detail: { kind: "rogue_dhcp", server: evil, eye: { id: "e", name: evil }, interface: evil, cidr: "", allowed: false } },
  ]);
  renderMonitor("/monitor/events", { api });
  await screen.findByRole("heading", { name: "Today" });
  expect(document.querySelector("main img")).toBeNull();
  expect(document.body.textContent).not.toContain("\u202e");
  expect(within(screen.getByRole("main")).getAllByText("<img src=x onerror=alert(1)>").length).toBeGreaterThan(4);
});

test("one line names a single switch that retired", async () => {
  const { api } = showing([
    { type: "gear.question", site: { id: "shop", name: "Workshop" }, detail: { kind: "gear", network: "Workshop", cause: "retired", gear: [{ address: "192.0.2.45", name: "North", why: "" }], total: 1, why: "after 14 days without a sign", help: "" } },
  ]);
  renderMonitor("/monitor/events", { api });
  expect(await rows()).toEqual(["North: Panoptes took it out of service after 14 days without a sign"]);
  expect(screen.getByRole("link", { name: "out of service" }).getAttribute("href")).toBe("/settings/switches/out-of-service");
});

test("one line says what's back in service by itself", async () => {
  const back = (gear: { address: string; name: string; why: string }[], total: number, why: string) =>
    ({ type: "gear.question", site: { id: "shop", name: "Workshop" }, detail: { kind: "gear", network: "Workshop", cause: "returned", gear, total, why, help: "" } }) as const;
  const { api } = showing([
    back([{ address: "192.0.2.45", name: "North", why: "" }], 1, ""),
    back([{ address: "192.0.2.47", name: "West (2)", why: "" }], 1, "the name West was taken, so it's now called West (2)"),
    back([{ address: "192.0.2.45", name: "North", why: "" }, { address: "192.0.2.46", name: "South", why: "" }], 2, ""),
  ]);
  renderMonitor("/monitor/events", { api });
  expect((await rows()).toSorted()).toEqual([
    "Network gear: 2 devices are back in service",
    "North: Is back in service",
    "West (2): Is back in service. The name West was taken, so it's now called West (2)",
  ]);
  for (const link of screen.getAllByRole("link", { name: "in service" })) expect(link.getAttribute("href")).toBe("/settings/switches");
});
