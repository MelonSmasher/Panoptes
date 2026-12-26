import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { AlertRuleMode, AlertRuleService, type CreateAlertRuleRequest, type PreviewAlertRuleRequest } from "../../../gen/panoptes/api/v1/alert_rule_pb";
import { EventReason, EventService, type CountEventsRequest, type ListEventsRequest } from "../../../gen/panoptes/api/v1/event_pb";
import {
  EmailSettings_Security as Security,
  NotificationService,
  RandomMacPolicy,
  type CreateChannelRequest,
  type ListDeliveriesRequest,
  type SetSubscriptionsRequest,
  type UpdateChannelRequest,
} from "../../../gen/panoptes/api/v1/notification_pb";
import { serverApi } from "./server";
import type { ChannelSettings, RuleSettings } from "./types";

const at = new Date("2026-03-01T12:00:00Z");
const occurredAt = timestampFromDate(at);
const tank = { id: "d1", name: "tank" };
const office = { id: "s1", name: "Office" };
const main = { id: "a1", name: "main" };

test("events", async () => {
  const web = { ip: "192.0.2.1", addressSpace: main, port: 443, transport: "tcp", protocol: "http" };
  const place = { ip: "192.0.2.1", space: main, port: 443, transport: "tcp", protocol: "http" };
  const rule = { id: "r1", name: "Doors" };
  const about = (id: string, type: string) => ({ id, type, at, baseline: false, device: tank, site: undefined });
  const seen: ListEventsRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(EventService, {
        listEvents(req) {
          seen.push(req);
          return {
            events: [
              { eventId: "1", type: "device.new", occurredAt, baseline: true, quietBecause: EventReason.FIRST_LOOK, device: tank, site: office },
              { eventId: "2", type: "device.ip_changed", occurredAt, device: tank, detail: { case: "ipChanged", value: { oldIp: "192.0.2.1", newIp: "192.0.2.2", addressSpace: main } } },
              { eventId: "3", type: "device.ip_conflict", occurredAt, device: tank, detail: { case: "ipConflict", value: { ip: "192.0.2.2", addressSpace: main, others: [{ id: "d2", name: "x" }], gateways: [{ protocol: "vrrp", group: 10, mac: "m" }], polled: office } } },
              { eventId: "4", type: "dhcp.rogue_server", occurredAt, detail: { case: "rogueDhcp", value: { server: "192.0.2.66", eye: { id: "e1", name: "eye" }, interface: "vlan10", cidr: "192.0.2.0/24", allowed: true } } },
              { eventId: "5", type: "device.updated", occurredAt, device: tank, detail: { case: "edited", value: { by: "", fields: ["tags"] } } },
              { eventId: "22", type: "device.classified", occurredAt, device: tank, detail: { case: "classified", value: { from: "printer", to: "print server" } } },
              { eventId: "6", type: "eye.offline", occurredAt, site: office, detail: { case: "eyes", value: { eyes: [{ id: "e1", name: "eye" }], lastHeardAt: occurredAt, wholeSite: true } } },
              { eventId: "20", type: "eye.overrun", occurredAt, site: office, detail: { case: "overrun", value: { eye: { id: "e1", name: "eye" }, interface: "vlan30", kind: "overheard", allInterfaces: true, loudestMac: "00:00:5e:00:53:0b", loudestPercent: 97 } } },
              {
                eventId: "23",
                type: "disk.filling",
                occurredAt,
                detail: { case: "disk", value: { holds: ["database"], percent: 92, urgent: true, daysLeft: 2, fastest: "history", loudEyes: [{ id: "e1", name: "eye" }] } },
              },
              { eventId: "21", type: "bus.filling", occurredAt, detail: { case: "bus", value: { stream: "OBS", percent: 75 } } },
              { eventId: "7", type: "service.opened", occurredAt, device: tank, detail: { case: "service", value: web } },
              { eventId: "7b", type: "service.closed", occurredAt, device: tank, detail: { case: "service", value: { ...web, silent: true } } },
              { eventId: "8", type: "service.cert_changed", occurredAt, device: tank, detail: { case: "certChanged", value: { service: web, oldName: "a", newName: "b", expiresAt: occurredAt } } },
              { eventId: "9", type: "service.cert_expiring", occurredAt, device: tank, detail: { case: "certExpiring", value: { service: web, name: "a", expiresAt: occurredAt } } },
              { eventId: "10", type: "service.hostkey_changed", occurredAt, device: tank, detail: { case: "hostkeyChanged", value: { service: web, oldFingerprint: "x", newFingerprint: "y" } } },
              { eventId: "11", type: "service.page_changed", occurredAt, device: tank, detail: { case: "pageChanged", value: { ip: "192.0.2.1", port: 80, old: { title: "Home" }, new: { login: true } } } },
              {
                eventId: "12",
                type: "vuln.new",
                occurredAt,
                device: tank,
                detail: {
                  case: "vulnerabilities",
                  value: {
                    vulnerabilities: [
                      { cveId: "CVE-1", severity: "critical", epss: 0.5, services: [{ port: 22, product: "OpenSSH", version: "9.6" }, { port: 2222, product: "OpenSSH", version: "9.6" }, { port: 80, product: "nginx" }] },
                      { cveId: "CVE-2", severity: "unknown" },
                    ],
                    total: 7,
                  },
                },
              },
              {
                eventId: "11",
                type: "rule.matched",
                occurredAt,
                detail: { case: "ruleMatched", value: { alertRule: rule, matches: [{ device: tank, ip: "192.0.2.1" }, { device: tank, ip: "192.0.2.1", port: 22, transport: "tcp", protocol: "ssh" }], total: 9 } },
              },
            ],
            nextCursor: "c2",
            types: ["device.new"],
          };
        },
      });
    }),
  );
  const page = await api.events({ type: "device.new", siteId: "s1", deviceId: "d1", from: at, hideBaseline: true }, "c1");
  expect(seen[0]).toMatchObject({ types: ["device.new"], siteIds: ["s1"], deviceId: "d1", from: occurredAt, hideBaseline: true, cursor: "c1" });
  expect(page.next).toBe("c2");
  expect(page.types).toEqual(["device.new"]);
  expect(page.events).toEqual([
    { id: "1", type: "device.new", at, baseline: true, quietBecause: "first_look", device: tank, site: office, detail: undefined },
    { id: "2", type: "device.ip_changed", at, baseline: false, device: tank, site: undefined, detail: { kind: "ip_changed", from: "192.0.2.1", to: "192.0.2.2", space: main } },
    { id: "3", type: "device.ip_conflict", at, baseline: false, device: tank, site: undefined, detail: { kind: "ip_conflict", ip: "192.0.2.2", space: main, others: [{ id: "d2", name: "x" }], gateways: [{ protocol: "vrrp", group: 10, mac: "m" }], polled: office } },
    { id: "4", type: "dhcp.rogue_server", at, baseline: false, device: undefined, site: undefined, detail: { kind: "rogue_dhcp", server: "192.0.2.66", eye: { id: "e1", name: "eye" }, interface: "vlan10", cidr: "192.0.2.0/24", allowed: true } },
    { id: "5", type: "device.updated", at, baseline: false, device: tank, site: undefined, detail: { kind: "edited", by: undefined, fields: ["tags"] } },
    { id: "22", type: "device.classified", at, baseline: false, device: tank, site: undefined, detail: { kind: "classified", from: "printer", to: "print server" } },
    { id: "6", type: "eye.offline", at, baseline: false, device: undefined, site: office, detail: { kind: "eyes", eyes: [{ id: "e1", name: "eye" }], lastHeard: at, wholeSite: true, stillOffline: [] } },
    { id: "20", type: "eye.overrun", at, baseline: false, device: undefined, site: office, detail: { kind: "overrun", of: "overheard", eye: { id: "e1", name: "eye" }, interface: "vlan30", everywhere: true, device: undefined, refused: 0, early: false, loudest: { mac: "00:00:5e:00:53:0b", percent: 97 } } },
    {
      id: "23",
      type: "disk.filling",
      at,
      baseline: false,
      device: undefined,
      site: undefined,
      detail: { kind: "disk", holds: ["database"], percent: 92, urgent: true, daysLeft: 2, fastest: "history", loudEyes: [{ id: "e1", name: "eye" }] },
    },
    { id: "21", type: "bus.filling", at, baseline: false, device: undefined, site: undefined, detail: { kind: "bus", stream: "OBS", percent: 75, subject: "", attempts: 0 } },
    { ...about("7", "service.opened"), detail: { kind: "service", place } },
    { ...about("7b", "service.closed"), detail: { kind: "service", place: { ...place, silent: true } } },
    { ...about("8", "service.cert_changed"), detail: { kind: "cert_changed", place, from: "a", to: "b", expires: at } },
    { ...about("9", "service.cert_expiring"), detail: { kind: "cert_expiring", place, name: "a", expires: at } },
    { ...about("10", "service.hostkey_changed"), detail: { kind: "hostkey_changed", place, from: "x", to: "y" } },
    { ...about("11", "service.page_changed"), detail: { kind: "page_changed", ip: "192.0.2.1", port: 80, from: { title: "Home", app: "", login: false }, to: { title: "", app: "", login: true } } },
    {
      ...about("12", "vuln.new"),
      detail: {
        kind: "vulnerabilities",
        worst: [
          { id: "CVE-1", severity: "critical", epss: 0.5, software: ["OpenSSH 9.6", "nginx"] },
          { id: "CVE-2", severity: "", epss: undefined, software: [] },
        ],
        total: 7,
      },
    },
    {
      ...about("11", "rule.matched"),
      device: undefined,
      detail: {
        kind: "rule_matched",
        rule,
        matches: [{ device: tank, ip: "192.0.2.1" }, { device: tank, ip: "192.0.2.1", service: { port: 22, transport: "tcp", protocol: "ssh" } }],
        total: 9,
      },
    },
  ]);

  await api.events({ hideBaseline: false });
  expect(seen[1]).toMatchObject({ types: [], siteIds: [], hideBaseline: false, cursor: "" });
  expect(seen[1]!.from).toBeUndefined();
});

test("how many events there were, by the same filters as the list", async () => {
  const seen: CountEventsRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(EventService, {
        countEvents(req) {
          seen.push(req);
          return { counts: [0, 3] };
        },
      });
    }),
  );
  const steps = { from: new Date("2026-06-17T00:00:00Z"), seconds: 3600, count: 2 };
  expect(await api.countEvents({ type: "device.new", siteId: "s", deviceId: "d", hideBaseline: true, until: new Date() }, steps)).toEqual([0, 3]);
  expect(seen[0]).toMatchObject({ types: ["device.new"], siteIds: ["s"], deviceId: "d", hideBaseline: true, stepSeconds: 3600, steps: 2, from: timestampFromDate(steps.from) });
  await api.countEvents({ types: ["vuln.kev"], hideBaseline: false }, steps);
  expect(seen[1]).toMatchObject({ types: ["vuln.kev"], siteIds: [], hideBaseline: false });
});

const hook: ChannelSettings = { name: "On call", enabled: true, target: { kind: "webhook", url: "https://hooks.example.com/x", plainHttp: false } };
const mail: ChannelSettings = {
  name: "Desk",
  enabled: false,
  target: { kind: "email", host: "mail.example.com", port: 587, security: "starttls", username: "u", from: "a@example.com", recipients: ["b@example.com"] },
};
const room: ChannelSettings = { name: "Room", enabled: true, target: { kind: "matrix", rooms: ["!a:example.com"], allowedUsers: ["@sam:example.com"] } };
const slack: ChannelSettings = { name: "Slack", enabled: true, target: { kind: "slack" } };
const teams: ChannelSettings = { name: "Teams", enabled: true, target: { kind: "teams" } };

test.each([hook, mail, room, slack, teams])("the channel $name arrives as it was sent", async (settings) => {
  const created: CreateChannelRequest[] = [];
  const updated: UpdateChannelRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(NotificationService, {
        createChannel(req) {
          created.push(req);
          return { channel: { channelId: "c1", settings: req.settings, hasSecret: true } };
        },
        updateChannel(req) {
          updated.push(req);
          return { channel: { channelId: "c1", settings: req.settings, health: { failingSince: occurredAt, lastError: "502", warnings: ["w"] } } };
        },
      });
    }),
  );
  expect(await api.createChannel(settings, "a secret")).toEqual({
    id: "c1",
    settings,
    hasSecret: true,
    lastDelivered: undefined,
    failingSince: undefined,
    lastError: "",
    warnings: [],
  });
  expect(created[0]!.secret).toBe("a secret");
  expect(await api.updateChannel("c1", settings)).toMatchObject({ settings, hasSecret: false, failingSince: at, lastError: "502", warnings: ["w"] });
  // Not setting it isn't the same as setting it to nothing.
  expect(updated[0]!.secret).toBeUndefined();
});

test("e-mail never goes out as plain text by mistake", async () => {
  let security: Security | undefined;
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(NotificationService, {
        createChannel({ settings }) {
          if (settings?.kind.case === "email") security = settings.kind.value.security;
          return { channel: { channelId: "c1", settings } };
        },
      });
    }),
  );
  await api.createChannel(mail, "");
  expect(security).toBe(Security.STARTTLS);
});

test("alerts about ports and roaming keep what they're for", async () => {
  const set: SetSubscriptionsRequest[] = [];
  const ports = [{ switchId: "sw", infrastructureDeviceId: "one", port: "Gi1" }, { switchId: "", infrastructureDeviceId: "two", port: "" }];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(NotificationService, {
        getNotifications: () => ({
          triggers: [
            { trigger: "mac_moved", name: "Device moved", hasRoaming: true, subscriptions: [{ channelId: "c1", allSites: true, includeRoaming: true }] },
            { trigger: "new_on_port", name: "New device on a port", hasPorts: true, subscriptions: [{ channelId: "c1", allSites: true, ports }, { channelId: "c2", allSites: true }] },
          ],
        }),
        setSubscriptions(req) {
          set.push(req);
          return {};
        },
      });
    }),
  );
  const [moved, onPort] = (await api.notifications()).triggers;
  expect(moved!.to[0]).toMatchObject({ roaming: true, ports: undefined });
  expect(onPort!.to.map((s) => s.ports)).toEqual([ports, []]);
  await api.subscribe("mac_moved", moved!.to);
  await api.subscribe("new_on_port", onPort!.to);
  expect(set[0]!.subscriptions[0]!.includeRoaming).toBe(true);
  expect(set[1]!.subscriptions[0]!.ports).toMatchObject(ports);
});

test("who's told, and what became of it", async () => {
  const set: SetSubscriptionsRequest[] = [];
  const asked: ListDeliveriesRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(NotificationService, {
        getNotifications: () => ({
          triggers: [
            {
              trigger: "new_device",
              name: "New device",
              hasRandomMacPolicy: true,
              subscriptions: [
                { channelId: "c1", allSites: true, randomMacs: RandomMacPolicy.IGNORE },
                { channelId: "c2", siteIds: ["s1"] },
                { channelId: "c3" },
              ],
            },
          ],
        }),
        setSubscriptions(req) {
          set.push(req);
          return {};
        },
        listDeliveries(req) {
          asked.push(req);
          const { states } = req;
          return {
            nextCursor: "older",
            deliveries: states.map((state) => ({ alertId: "a1", channel: { id: "c1", name: "On call" }, title: "x", state, createdAt: occurredAt, attempts: 3, statusCode: 502 })),
          };
        },
      });
    }),
  );
  const { triggers } = await api.notifications();
  const to = [
    { channelId: "c1", siteIds: undefined, randomized: "ignore" as const },
    { channelId: "c2", siteIds: ["s1"], randomized: "digest" as const },
    // Its sites are gone, which isn't the same as every site.
    { channelId: "c3", siteIds: [], randomized: "digest" as const },
  ];
  expect(triggers).toEqual([{ id: "new_device", name: "New device", ruleId: undefined, perDevice: true, hasRoaming: false, hasPorts: false, to }]);
  await api.subscribe("new_device", to);
  expect(set[0]!.subscriptions.map((s) => [s.channelId, s.allSites, s.siteIds, s.randomMacs])).toEqual([
    ["c1", true, [], RandomMacPolicy.IGNORE],
    ["c2", false, ["s1"], RandomMacPolicy.DIGEST],
    ["c3", false, [], RandomMacPolicy.DIGEST],
  ]);
  expect(await api.deliveries({ state: "failed", channelId: "c1" }, "c9")).toEqual({
    deliveries: [
      {
        alertId: "a1",
        channel: { id: "c1", name: "On call" },
        target: "",
        title: "x",
        digest: false,
        state: "failed",
        created: at,
        next: undefined,
        attempts: 3,
        statusCode: 502,
        error: "",
      },
    ],
    next: "older",
  });
  expect(asked[0]).toMatchObject({ channelId: "c1", cursor: "c9" });
  expect((await api.deliveries({})).deliveries).toEqual([]);
});

test("alert rules, and what they would match", async () => {
  const created: CreateAlertRuleRequest[] = [];
  const asked: PreviewAlertRuleRequest[] = [];
  const device = { id: "d1", name: "tank" };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(AlertRuleService, {
        createAlertRule(req) {
          created.push(req);
          return { rule: { alertRuleId: "r1", settings: req.settings, savedSearch: { id: "s1", name: "Telnet" }, trigger: "rule_r1", matches: 2, checkedAt: occurredAt, problem: "", incompleteDevices: 3 } };
        },
        previewAlertRule(req) {
          asked.push(req);
          return req.ignored.length > 0
            ? { services: false, matches: 1, ignored: 1, examples: [{ device, ip: "192.0.2.1" }] }
            : { services: true, matches: 1, incompleteDevices: 1, examples: [{ device, ip: "192.0.2.1", addressSpace: { id: "a1", name: "main" }, port: 23, transport: "tcp", protocol: "telnet" }] };
        },
      });
    }),
  );
  const settings: RuleSettings = {
    name: "Telnet",
    searchId: "s1",
    mode: "every_time",
    repeatHours: 24,
    enabled: true,
    ignored: [{ ip: "192.0.2.9", port: 23, note: "Known", space: { id: "a1", name: "main" } }, { ip: "192.0.2.9", port: 23, note: "Everywhere" }],
  };
  expect(await api.createRule(settings)).toEqual({
    id: "r1",
    settings,
    search: { id: "s1", name: "Telnet" },
    trigger: "rule_r1",
    checked: at,
    matches: 2,
    lastMatched: undefined,
    problem: undefined,
    incomplete: 3,
  });
  expect(created[0]!.settings).toMatchObject({
    savedSearchId: "s1",
    mode: AlertRuleMode.EVERY_TIME,
    repeatHours: 24,
  });
  expect(created[0]!.settings!.ignored.map((i) => i.addressSpace?.id)).toEqual(["a1", undefined]);
  expect(await api.previewRule("s1", [])).toEqual({
    services: true,
    matches: 1,
    ignored: 0,
    examples: [{ device, ip: "192.0.2.1", space: { id: "a1", name: "main" }, service: { port: 23, transport: "tcp", protocol: "telnet" } }],
    incomplete: 1,
  });
  expect((await api.previewRule("s1", settings.ignored)).examples).toEqual([{ device, ip: "192.0.2.1", service: undefined }]);
  expect(asked[1]!.ignored).toMatchObject([{ ip: "192.0.2.9", port: 23, addressSpace: { id: "a1" } }, { ip: "192.0.2.9", port: 23 }]);
});
