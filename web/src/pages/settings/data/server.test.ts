import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { LookupGroup, LookupKeyService, ScriptKeyService, UserAccess_Kind, UserService, type CreateLookupKeyRequest, type CreateScriptKeyRequest, type CreateUserRequest } from "../../../gen/panoptes/api/v1/admin_pb";
import { AuditEntry_By, AuditService, type ListAuditEntriesRequest } from "../../../gen/panoptes/api/v1/audit_pb";
import { Role } from "../../../gen/panoptes/api/v1/session_pb";
import { EyeService, EyeState, type CreateEnrollmentTokenRequest } from "../../../gen/panoptes/api/v1/eye_pb";
import {
  GuardChange_Kind,
  PortScan_State,
  RangeOffer_Doubt,
  SettingsService,
  type CheckRangeRequest,
  type SetCommonPortsRequest,
  type CreateRangeRequest,
} from "../../../gen/panoptes/api/v1/settings_pb";
import { WorkerService, WorkerState } from "../../../gen/panoptes/api/v1/worker_pb";
import { serverApi } from "./server";
import type { RangeSettings } from "./types";

const at = new Date("2026-03-01T12:00:00Z");
const createdAt = timestampFromDate(at);

test("users", async () => {
  const seen: CreateUserRequest[] = [];
  const changed: object[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(UserService, {
        listUsers: () => ({
          users: [
            { userId: "u1", username: "sam", role: Role.ADMIN, createdAt, lastSignedInAt: createdAt, owner: true },
            { userId: "u2", username: "robin", role: Role.MEMBER, createdAt, disabled: true },
          ],
        }),
        enableUser: ({ userId }) => ({ user: { userId, username: "robin", role: Role.MEMBER, createdAt } }),
        createUser(req) {
          seen.push(req);
          return { user: { userId: "u3", username: req.username, role: req.role, createdAt } };
        },
        listUserAccess: ({ userId }) => ({
          access: [
            { id: `${userId}-key`, kind: UserAccess_Kind.LOOKUP_KEY, name: "firewall", createdAt, lastUsedAt: createdAt },
            { id: "t1", kind: UserAccess_Kind.EYE_TOKEN, name: "Office", createdAt, expiresAt: createdAt },
            { id: "t2", kind: UserAccess_Kind.WORKER_TOKEN, name: "scanner", createdAt },
            { id: "x", kind: 9 as UserAccess_Kind, name: "newer", createdAt },
          ],
          servers: ["DHCP East"],
        }),
        setUserRole(req) {
          changed.push({ ...req });
          return { left: [{ id: "k2", kind: UserAccess_Kind.SCRIPT_KEY, name: "script", createdAt }] };
        },
        disableUser(req) {
          changed.push({ ...req });
          return {};
        },
      });
    }),
  );
  expect(await api.users()).toEqual([
    { id: "u1", username: "sam", role: "admin", created: at, lastSignedIn: at, disabled: false, owner: true },
    { id: "u2", username: "robin", role: "member", created: at, lastSignedIn: undefined, disabled: true, owner: false },
  ]);
  expect(await api.createUser({ username: "ash", password: "correct horse battery", role: "member" })).toMatchObject({ id: "u3", role: "member" });
  expect(await api.enableUser("u2")).toMatchObject({ id: "u2", disabled: false });
  expect(seen[0]).toMatchObject({ username: "ash", password: "correct horse battery", role: Role.MEMBER });
  const { made, servers } = await api.userAccess("u2");
  expect(servers).toEqual(["DHCP East"]);
  expect(made).toEqual([
    { id: "u2-key", kind: "key", name: "firewall", created: at, lastUsed: at, expires: undefined },
    { id: "t1", kind: "eye_token", name: "Office", created: at, lastUsed: undefined, expires: at },
    { id: "t2", kind: "worker_token", name: "scanner", created: at, lastUsed: undefined, expires: undefined },
    { id: "x", kind: "other", name: "newer", created: at, lastUsed: undefined, expires: undefined },
  ]);
  expect((await api.setUserRole("u2", "viewer", ["t1"])).map((a) => `${a.kind} ${a.name}`)).toEqual(["key script"]);
  expect(await api.disableUser("u2", [])).toEqual([]);
  expect(changed).toMatchObject([{ userId: "u2", role: Role.VIEWER, revokeIds: ["t1"] }, { userId: "u2", revokeIds: [] }]);
});

test("people who come through a provider", async () => {
  const identity = { issuer: "https://login.example.com", subject: "s", username: "ash", name: "Ash", email: "ash@example.net", emailConfirmed: false };
  const asked: object[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(UserService, {
        listUsers: () => ({
          users: [{ userId: "u1", username: "kit", role: Role.VIEWER, createdAt, link: { issuer: identity.issuer, linkedAt: createdAt } }],
          waiting: [{ waitingId: "w1", identity, username: "ash-2", firstSeenAt: createdAt, lastSeenAt: createdAt }],
        }),
        letIn: ({ waitingId, role }) => (asked.push({ waitingId, role }), { user: { userId: "u2", username: "ash-2", role, createdAt } }),
        turnAway: ({ waitingId }) => (asked.push({ waitingId }), {}),
        removeLink: ({ userId, newPassword }) => (asked.push({ userId, newPassword }), { user: { userId, username: "kit", role: Role.VIEWER, createdAt } }),
      });
    }),
  );
  expect((await api.users())[0]!.link).toEqual({ issuer: identity.issuer, since: at });
  expect(await api.waiting()).toEqual([
    { id: "w1", username: "ash-2", firstSeen: at, lastSeen: at, identity: { issuer: identity.issuer, username: "ash", name: "Ash", email: "ash@example.net", emailConfirmed: false } },
  ]);
  expect(await api.letIn("w1", "member")).toMatchObject({ id: "u2", role: "member" });
  await api.turnAway("w1");
  expect((await api.removeLink("u1", "pw")).link).toBeUndefined();
  expect(asked).toEqual([{ waitingId: "w1", role: Role.MEMBER }, { waitingId: "w1" }, { userId: "u1", newPassword: "pw" }]);
});

test("the log of changes", async () => {
  const seen: ListAuditEntriesRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(AuditService, {
        listAuditEntries(req) {
          seen.push(req);
          return {
            entries: [
              {
                entryId: "e1", at: createdAt, by: AuditEntry_By.USER, user: { id: "u1", name: "sam" }, from: "192.0.2.2", action: "site.changed", objectId: "s", objectName: "Annex",
                details: [
                  { name: "a", what: { case: "value", value: "x" } },
                  { name: "b", what: { case: "change", value: { before: "", after: "y" } } },
                  { name: "c", what: { case: "count", value: { added: 2 } } },
                  { name: "d", what: { case: "changed", value: true } },
                ],
              },
              { entryId: "e2", at: createdAt, by: AuditEntry_By.HOST, action: "user.made_owner", canUndo: true },
              { entryId: "e3", at: createdAt, by: AuditEntry_By.NOBODY, action: "user.sign_in_failed" },
            ],
            nextCursor: seen.length === 1 ? "c1" : "",
            actions: ["site.changed"],
          };
        },
      });
    }),
  );
  const page = await api.changes({ user: "u1", kind: "site", action: "site.changed", object: "s", from: at, until: at });
  expect(page).toMatchObject({ next: "c1", actions: ["site.changed"] });
  expect(page.entries[0]).toEqual({
    id: "e1", at, by: "user", user: { id: "u1", name: "sam" }, from: "192.0.2.2", action: "site.changed", objectId: "s", objectName: "Annex",
    details: [{ name: "a", kind: "is", value: "x" }, { name: "b", kind: "became", before: "", after: "y" }, { name: "c", kind: "count", added: 2, removed: 0 }, { name: "d", kind: "different" }],
  });
  expect(page.entries.slice(1).map((e) => [e.by, e.user, e.canUndo])).toEqual([["host", undefined, true], ["nobody", undefined, undefined]]);
  expect(seen[0]).toMatchObject({ userId: "u1", kind: "site", actions: ["site.changed"], objectId: "s", from: createdAt, until: createdAt });
  expect((await api.changes({}, "c1")).next).toBeUndefined();
  expect(seen[1]).toMatchObject({ userId: "", kind: "", actions: [], objectId: "", cursor: "c1" });
});

test("lookup keys", async () => {
  const seen: CreateLookupKeyRequest[] = [];
  const main = { id: "a1", name: "main" };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(LookupKeyService, {
        listLookupKeys: () => ({ keys: [{ keyId: "k1", name: "firewall", addressSpaces: [main], perMinute: 6000, createdAt, revokedAt: createdAt, groups: [LookupGroup.VULNERABILITIES, 99 as LookupGroup] }] }),
        createLookupKey(req) {
          seen.push(req);
          return { key: { keyId: "k2", name: req.name, addressSpaces: [main], perMinute: 50, createdAt }, secret: "s" };
        },
      });
    }),
  );
  expect(await api.keys()).toEqual([
    { id: "k1", name: "firewall", spaces: [main], perMinute: 6000, extras: ["vulnerabilities"], created: at, lastUsed: undefined, revoked: at },
  ]);
  const { key, secret } = await api.createKey({ name: "door", spaces: ["a1"], perMinute: 50, extras: ["services"] });
  expect([key.id, secret]).toEqual(["k2", "s"]);
  expect(seen[0]).toMatchObject({ name: "door", addressSpaceIds: ["a1"], perMinute: 50, groups: [LookupGroup.SERVICES] });
});

test("script keys", async () => {
  const seen: CreateScriptKeyRequest[] = [];
  const woken: string[] = [];
  const one = { keyId: "k1", name: "report", vulnerabilities: true, createdAt, sleepsAt: createdAt };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(ScriptKeyService, {
        listScriptKeys: () => ({ keys: [{ ...one, notes: true, lastUsedAt: createdAt, lastUsedFrom: "192.0.2.7", revokedAt: createdAt, expiresAt: createdAt }] }),
        createScriptKey(req) {
          seen.push(req);
          return { key: one, secret: "s" };
        },
        wakeScriptKey({ keyId }) {
          woken.push(keyId);
          return { key: one };
        },
      });
    }),
  );
  const plain = { id: "k1", name: "report", vulnerabilities: true, notes: false, created: at, sleeps: at };
  expect(await api.scriptKeys()).toEqual([{ ...plain, notes: true, lastUsed: at, lastFrom: "192.0.2.7", revoked: at, expires: at }]);
  expect(await api.createScriptKey({ name: "report", vulnerabilities: true, notes: false, expires: at })).toEqual({ key: plain, secret: "s" });
  expect(seen[0]).toMatchObject({ name: "report", vulnerabilities: true, notes: false, expiresAt: createdAt });
  await api.createScriptKey({ name: "report", vulnerabilities: false, notes: true });
  expect(seen[1]?.expiresAt).toBeUndefined();
  expect(await api.wakeScriptKey("k1")).toEqual(plain);
  expect(woken).toEqual(["k1"]);
});

const main = { id: "a1", name: "main" };
const office = { id: "s1", name: "Office" };
const attached = { interface: "vlan10", sweepMinutes: 30, refreshMinutes: 5, ipv6ProbeMinutes: 30, neighborTableMinutes: 5, listen: ["arp", "mdns"], askMinutes: 15 };
const common = { eyeId: "e1", cidr: "192.0.2.0/24", siteId: "s1", reverseDns: true, resolvers: ["192.0.2.53"], packetsPerSecond: 50 };

test("which DHCP servers belong where", async () => {
  const seen: unknown[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        listDhcpServers: () => ({
          segments: [
            { eye: { id: "e1", name: "eye-office" }, site: office, interface: "vlan10", cidrs: ["192.0.2.0/24"], learning: true, more: 3, refused: 95n, lastRefusedAt: createdAt, servers: [{ server: "192.0.2.1", allowed: true, firstHeardAt: createdAt, lastHeardAt: createdAt }] },
          ],
        }),
        allowDhcpServer(req) {
          seen.push(req);
          return { server: { server: "0001", allowed: true } };
        },
        removeDhcpServer(req) {
          seen.push(req);
          return {};
        },
      });
    }),
  );
  const [segment] = await api.dhcp();
  expect(segment).toEqual({
    eye: { id: "e1", name: "eye-office" }, site: office, interface: "vlan10", cidrs: ["192.0.2.0/24"], learning: true, more: 3, refused: { times: 95, last: at }, servers: [{ server: "192.0.2.1", allowed: true, first: at, last: at }],
  });
  expect(await api.allowDhcpServer(segment!, "00:01")).toEqual({ server: "0001", allowed: true, first: undefined, last: undefined });
  await api.removeDhcpServer(segment!, "0001");
  expect(seen).toMatchObject([{ eyeId: "e1", interface: "vlan10", server: "00:01" }, { eyeId: "e1", interface: "vlan10", server: "0001" }]);
});

test("where the networks are", async () => {
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        getSettings: () => ({
          sites: [{ siteId: "s1", name: "Office", addressSpace: main, createdAt }],
          addressSpaces: [{ addressSpaceId: "a1", name: "main", createdAt }],
          ranges: [
            {
              rangeId: "r1",
              settings: { ...common, addressSpaceId: "a1", reach: { case: "attached", value: attached } },
              eye: { id: "e1", name: "eye-office" },
              site: office,
              addressSpace: main,
              sweepSeconds: 3,
              lastSweep: { finishedAt: createdAt, ok: false, blanketResponder: true },
            },
          ],
          exclusions: [{ exclusionId: "x1", cidr: "192.0.2.9/32", reason: "Fragile" }],
          ownedNetworks: [{ cidr: "203.0.113.0/24", note: "Ours" }],
          macConventions: [{ prefix: "02:42", note: "Docker's containers", builtIn: true }, { prefix: "06:00:5e", note: "The cluster", createdAt }],
          commonPorts: [{ tcp: [22, 80], udp: [53], builtIn: true }, { site: office, tcp: [22] }],
          attachedDefaults: { reverseDns: true, reach: { case: "attached", value: attached } },
          routedDefaults: { reverseDns: true, reach: { case: "routed", value: { sweepMinutes: 30, tcpPorts: [22] } } },
        }),
      });
    }),
  );
  const network = await api.network();
  expect(network.sites).toEqual([{ ...office, space: main }]);
  expect(network.spaces).toEqual([main]);
  expect(network.ranges).toEqual([
    {
      id: "r1",
      settings: { ...common, portScan: true, spaceId: "a1", reach: { kind: "attached", ...attached } },
      eye: { id: "e1", name: "eye-office" },
      site: office,
      space: main,
      sweepSeconds: 3,
      // An older server doesn't say, and then the page doesn't either.
      scans: { state: "unknown", worker: undefined, change: undefined },
      guardLacks: undefined,
      // A sweep that didn't count needs a reason, even if the server has none.
      lastSweep: { finished: at, problem: "it didn't cover the whole range", lastOk: undefined, blanketResponder: true },
    },
  ]);
  expect(network.exclusions).toEqual([{ id: "x1", cidr: "192.0.2.9/32", space: undefined, reason: "Fragile" }]);
  expect(network.owned).toEqual([{ cidr: "203.0.113.0/24", note: "Ours" }]);
  expect(network.macBlocks).toEqual([
    { prefix: "02:42", note: "Docker's containers", builtIn: true },
    { prefix: "06:00:5e", note: "The cluster", builtIn: false },
  ]);
  expect(network.commonPorts).toEqual([
    { site: undefined, tcp: [22, 80], udp: [53], builtIn: true },
    { site: office, tcp: [22], udp: [], builtIn: false },
  ]);
  expect(network.defaults.routed.reach).toEqual({ kind: "routed", anchor: "", sweepMinutes: 30, tcpPorts: [22] });
  expect(network.defaults.attached.reach).toEqual({ kind: "attached", ...attached });
});

test.each([
  { kind: "attached" as const, ...attached },
  { kind: "routed" as const, anchor: "192.0.2.1", sweepMinutes: 60, tcpPorts: [443] },
])("a $kind range arrives as it was sent", async (reach) => {
  const seen: CreateRangeRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        createRange(req) {
          seen.push(req);
          return { range: { rangeId: "r1", settings: req.settings, eye: { id: "e1", name: "eye-office" }, site: office, addressSpace: main } };
        },
      });
    }),
  );
  const settings: RangeSettings = { ...common, portScan: true, spaceId: "a1", reach };
  expect((await api.createRange(settings)).settings).toEqual(settings);
  expect(seen[0]!.settings).toMatchObject({ cidr: "192.0.2.0/24", addressSpaceId: "a1", reach: { case: reach.kind } });
});

test("eyes, and what they say about themselves", async () => {
  const eye = {
    eyeId: "e1",
    name: "eye-office",
    site: office,
    routedAddressSpace: main,
    state: EyeState.DEGRADED,
    problems: ["interface missing"],
    lastHeardAt: createdAt,
    newestConfigVersion: 7n,
    appliedConfigVersion: 6n,
    ranges: 1,
  };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(EyeService, {
        listEyes: () => ({ eyes: [eye] }),
        getEye: () => ({
          eye: {
            ...eye,
            status: {
              guard: { state: "ok", vlanInterfaces: ["vlan10"] },
              collectors: [
                { method: "arp_sweep", range: { id: "r1", name: "192.0.2.0/24" }, state: "error", message: "gone", intervalMinutes: 30 },
                { method: "mdns", interface: "vlan10", state: "from the future" },
                { method: "snmp_fdb", device: { id: "s1", name: "ExampleSwitch" }, state: "error" },
              ],
              backlog: { messages: 3n, bytes: 4096n, maxBytes: 1n << 29n },
            },
            speaksForOthers: [{ how: 2, mac: "00:00:5e:00:53:01", interface: "vlan20", lastAt: createdAt }],
          },
        }),
      });
    }),
  );
  const [listed] = await api.eyes();
  expect(listed).toMatchObject({ id: "e1", state: "degraded", problems: ["interface missing"], upToDate: false, lastHeard: at, status: undefined });
  const { status, speaksForOthers } = await api.eye("e1");
  expect(speaksForOthers).toMatchObject([{ how: "repeats", device: undefined, mac: "00:00:5e:00:53:01", where: "vlan20", last: at }]);
  expect(status!.guard).toMatchObject({ state: "ok", vlanInterfaces: ["vlan10"], managementInterfaces: [] });
  expect(status!.collectors.map((c) => [c.method, c.range?.name, c.interface, c.state])).toEqual([
    ["arp_sweep", "192.0.2.0/24", "", "error"],
    ["mdns", undefined, "vlan10", "warning"],
    ["snmp_fdb", undefined, "", "error"],
  ]);
  expect(status!.collectors[2]!.device).toEqual({ id: "s1", name: "ExampleSwitch" });
  expect(status!.backlog).toMatchObject({ messages: 3, bytes: 4096, maxBytes: 2 ** 29 });
  expect(status!.conntrack).toBeUndefined();
});

test("a token is for a site or for an eye", async () => {
  const seen: CreateEnrollmentTokenRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(EyeService, {
        createEnrollmentToken(req) {
          seen.push(req);
          return { token: { tokenId: "t1", site: office, createdAt, expiresAt: createdAt }, secret: "panoptes1_x", serverUrl: "https://panoptes.example:8444" };
        },
      });
    }),
  );
  expect(await api.createToken({ siteId: "s1" })).toEqual({
    token: { id: "t1", site: office, eye: undefined, created: at, expires: at },
    secret: "panoptes1_x",
    serverUrl: "https://panoptes.example:8444",
  });
  await api.createToken({ eyeId: "e1" });
  expect(seen.map((r) => r.for)).toEqual([
    { case: "siteId", value: "s1" },
    { case: "eyeId", value: "e1" },
  ]);
});

test("common ports, at one site and at every other", async () => {
  const seen: SetCommonPortsRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        setCommonPorts(req) {
          seen.push(req);
          return {};
        },
      });
    }),
  );
  await api.setCommonPorts("s1", { tcp: [22], udp: [53] });
  await api.setCommonPorts(undefined, { tcp: [], udp: [] });
  await api.resetCommonPorts("s1");
  await api.resetCommonPorts(undefined);
  expect(seen.map(({ siteId, tcp, udp, reset }) => ({ siteId, tcp, udp, reset }))).toEqual([
    { siteId: "s1", tcp: [22], udp: [53], reset: false },
    { siteId: "", tcp: [], udp: [], reset: false },
    { siteId: "s1", tcp: [], udp: [], reset: true },
    { siteId: "", tcp: [], udp: [], reset: true },
  ]);
});

test("a range can be checked before it's saved", async () => {
  const seen: CheckRangeRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        checkRange(req) {
          seen.push(req);
          return {
            sweepSeconds: 94,
            portScan: { state: PortScan_State.GUARDED, worker: { id: "w1", name: "worker" }, change: { kind: GuardChange_Kind.WORKER_VLAN, host: "scanner", interface: "vlan30", network: "192.0.2.0/24", noWorkerSection: true, addresses: { agent: "a:1", nats: ["n:2"] } } },
            eyeGuard: req.rangeId ? { kind: GuardChange_Kind.EYE_VLAN, interface: "vlan30", canAllow: true } : undefined,
          };
        },
      });
    }),
  );
  const settings: RangeSettings = { ...common, portScan: true, spaceId: "a1", reach: { kind: "attached", ...attached } };
  const scans = { state: "guarded", worker: { id: "w1", name: "worker" }, change: { kind: "worker_vlan", host: "scanner", interface: "vlan30", network: "192.0.2.0/24", canAllow: false, addresses: { agent: "a:1", nats: ["n:2"] } } };
  expect(await api.checkRange(settings, "r1")).toEqual({ sweepSeconds: 94, scans, guardLacks: { kind: "eye_vlan", host: "", interface: "vlan30", network: "", canAllow: true, addresses: undefined } });
  expect(await api.checkRange({ ...settings, portScan: false })).toEqual({ sweepSeconds: 94, scans, guardLacks: undefined });
  expect(seen.map((r) => r.settings!.skipPortScan)).toEqual([false, true]);
  expect(seen.map((r) => r.rangeId)).toEqual(["r1", ""]);
  expect(seen[0]!.settings).toMatchObject({ cidr: "192.0.2.0/24", reach: { case: "attached" } });
});

test("the networks that routers know", async () => {
  const said: object[] = [];
  const settings: RangeSettings = { ...common, portScan: true, spaceId: "a1", reach: { kind: "routed", anchor: "192.0.2.1", sweepMinutes: 30, tcpPorts: [22] } };
  const { reach, spaceId, portScan: _, ...rest } = settings;
  const named = { router: { id: "gw", name: "gw" }, eye: { id: "e1", name: "east" }, addressSpace: { id: "a1", name: "main" } };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        listRangeOffers: () => ({
          offers: [
            { ...named, settings: { ...rest, addressSpaceId: spaceId, reach: { case: "routed", value: { anchor: "192.0.2.1", sweepMinutes: 30, tcpPorts: [22] } } }, interface: "eth1.30", vlan: 30, vlanName: "Printers", addresses: 256, chosen: true, portScan: { state: PortScan_State.SCANNED } },
            { ...named, settings: { ...rest, addressSpaceId: spaceId, reach: { case: "routed", value: { anchor: "192.0.2.1", sweepMinutes: 30, tcpPorts: [22] } } }, doubts: [RangeOffer_Doubt.PROVIDER, 99 as RangeOffer_Doubt], dismissedAt: timestampFromDate(new Date(5000)) },
          ],
          providerNetworks: ["10.0.99.0/24"],
        }),
        dismissRangeOffer: ({ addressSpaceId, cidr }) => (said.push({ no: addressSpaceId, cidr }), {}),
        restoreRangeOffer: ({ addressSpaceId, cidr }) => (said.push({ yes: addressSpaceId, cidr }), {}),
      });
    }),
  );
  const who = { router: named.router, eye: named.eye, space: named.addressSpace };
  expect(reach.kind).toBe("routed");
  expect(await api.rangeOffers()).toEqual({
    provider: ["10.0.99.0/24"],
    offers: [
      { ...who, settings, interface: "eth1.30", alias: "", vlan: 30, vlanName: "Printers", addresses: 256, chosen: true, doubts: [], scans: { state: "scanned" } },
      { ...who, settings, interface: "", alias: "", vlanName: "", addresses: 0, chosen: false, doubts: ["provider", "unknown"], scans: { state: "unknown" }, dismissed: new Date(5000) },
    ],
  });
  await api.dismissOffer("a1", "192.0.2.0/24");
  await api.restoreOffer("a1", "192.0.2.0/24");
  expect(said).toEqual([{ no: "a1", cidr: "192.0.2.0/24" }, { yes: "a1", cidr: "192.0.2.0/24" }]);
});

test("workers, and the tokens that let them in", async () => {
  const seen: unknown[] = [];
  const from = { workerId: "w1", name: "worker", addressSpaces: [main], enrolledAt: createdAt, lastHeardAt: createdAt, softwareVersion: "1", scanning: 2, tooOld: true, guardProblem: "a test" };
  const token = { secret: "panoptes1_x", serverUrl: "https://panoptes.example:8444", expiresAt: createdAt };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(WorkerService, {
        listWorkers: () => ({
          workers: [
            { ...from, state: WorkerState.ONLINE },
            { workerId: "w2", name: "new", state: WorkerState.NOT_ENROLLED, tokenExpiresAt: createdAt },
            { workerId: "w3", name: "old", state: WorkerState.REVOKED, revokedAt: createdAt },
            { workerId: "w4", name: "later", state: 99 as WorkerState },
          ],
        }),
        createWorker({ name, addressSpaceIds }) {
          seen.push([name, addressSpaceIds]);
          return { worker: from, token };
        },
        createWorkerToken({ workerId }) {
          seen.push(workerId);
          return { worker: from, token };
        },
        updateWorker({ workerId, name, addressSpaceIds, sites }) {
          seen.push([workerId, name, addressSpaceIds, sites ? sites.siteIds : "as they are"]);
          return { worker: { ...from, name } };
        },
        revokeWorker({ workerId }) {
          seen.push(workerId);
          return {};
        },
      });
    }),
  );
  const [online, fresh, revoked, later] = await api.workers();
  expect(online).toEqual({ id: "w1", name: "worker", spaces: [main], sites: [], state: "online", lastHeard: at, enrolled: at, version: "1", scanning: 2, tooOld: true, unguarded: "a test" });
  expect([fresh!.state, fresh!.tokenExpires]).toEqual(["not_enrolled", at]);
  expect([revoked!.state, revoked!.revoked]).toEqual(["revoked", at]);
  expect(later!.state).toBe("offline");
  expect(await api.createWorker({ name: "worker", spaceIds: ["a1"], siteIds: ["harbor"] })).toMatchObject({ worker: { id: "w1" }, secret: "panoptes1_x", serverUrl: "https://panoptes.example:8444", expires: at });
  expect((await api.createWorkerToken("w1")).secret).toBe("panoptes1_x");
  expect((await api.updateWorker("w1", { name: "n", spaceIds: [], siteIds: [] })).name).toBe("n");
  await api.updateWorker("w1", { name: "m", spaceIds: [] });
  await api.revokeWorker("w1");
  expect(seen).toEqual([["worker", ["a1"]], "w1", ["w1", "n", [], []], ["w1", "m", [], "as they are"], "w1"]);
});

test("an eye in a state from a newer server is worth a look", async () => {
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(EyeService, { listEyes: () => ({ eyes: [{ eyeId: "e1", name: "eye", state: 99 as EyeState }] }) });
    }),
  );
  expect((await api.eyes())[0]!.state).toBe("degraded");
});

test("the trial of every port, and that its setting has changed without a restart", async () => {
  let differs = true;
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(SettingsService, {
        getEveryPort: () => ({
          available: true,
          trial: { total: 1, devices: [{ id: "a", name: "tank" }] },
          trialUnknown: 2,
          trialMissing: [{ id: "old", name: "nas" }],
          unscanned: { total: 1, devices: [{ id: "b", name: "relay" }] },
          settingDiffers: differs,
        }),
      });
    }),
  );
  const all = await api.everyPort(false);
  expect(all.trial).toEqual({ total: 1, first: [{ id: "a", name: "tank" }], unknown: 2, missing: [{ id: "old", name: "nas" }] });
  expect(all.unscanned).toEqual({ total: 1, first: [{ id: "b", name: "relay" }] });
  expect(all.settingDiffers).toBe(true);
  differs = false;
  expect((await api.everyPort(false)).settingDiffers).toBe(false);
});
