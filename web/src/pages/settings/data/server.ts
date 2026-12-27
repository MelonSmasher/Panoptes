import type { Timestamp } from "@bufbuild/protobuf/wkt";
import { timestampDate, timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { readIdentity, readLink, readRole } from "../../../auth/auth";
import {
  LookupGroup,
  LookupKeyService,
  ScriptKeyService,
  UserAccess_Kind,
  UserService,
  type UserAccess as ApiAccess,
  type WaitingPerson as ApiWaiting,
  type LookupKey as ApiKey,
  type ScriptKey as ApiScriptKey,
  type User as ApiUser,
} from "../../../gen/panoptes/api/v1/admin_pb";
import { AuditEntry_By, AuditService, type AuditEntry } from "../../../gen/panoptes/api/v1/audit_pb";
import {
  EyeService,
  EyeState as ApiEyeState,
  type EnrollmentToken as ApiToken,
  type Eye as ApiEye,
  type EyeStatus as ApiEyeStatus,
} from "../../../gen/panoptes/api/v1/eye_pb";
import type { Named as ApiNamed } from "../../../gen/panoptes/api/v1/search_pb";
import { ScanService, type PictureSettings } from "../../../gen/panoptes/api/v1/scan_pb";
import { Role as ApiRole } from "../../../gen/panoptes/api/v1/session_pb";
import {
  EveryPortEstimate_Limit,
  EveryPortEstimate_Problem,
  GuardChange_Kind,
  PortScan_State,
  RangeOffer_Doubt,
  SettingsService,
  type DhcpServer as ApiDhcpServer,
  type EveryPortLeftOut,
  type Exclusion as ApiExclusion,
  type GuardChange as ApiGuardChange,
  type MacConvention as ApiMacConvention,
  type WifiName as ApiWifiName,
  type VisitorNetwork as ApiVisitorNetwork,
  type PortScan as ApiPortScan,
  type Range as ApiRange,
  type RangeOffer as ApiRangeOffer,
  type RangeSettings as ApiRangeSettings,
  type Site as ApiSite,
} from "../../../gen/panoptes/api/v1/settings_pb";
import { WorkerService, WorkerState as ApiWorkerState, type Worker as ApiWorker, type WorkerToken } from "../../../gen/panoptes/api/v1/worker_pb";
import { singleApi } from "./single";
import { collector, switchesApi } from "./switches";
import { speaker } from "../../search/data/speakers";
import { signInServer } from "./signInServer";
import { tagRulesServer } from "./tagRulesServer";
import { manyServer } from "../../search/data/manyServer";
import type * as t from "./types";

/** Asks the server. This is the only place that knows the messages it speaks in. */
export function serverApi(transport: Transport): t.SettingsApi {
  const users = createClient(UserService, transport);
  const keys = createClient(LookupKeyService, transport);
  const scripts = createClient(ScriptKeyService, transport);
  const log = createClient(AuditService, transport);
  const settings = createClient(SettingsService, transport);
  const eyes = createClient(EyeService, transport);
  const workers = createClient(WorkerService, transport);
  const scans = createClient(ScanService, transport);
  return {
    ...tagRulesServer(transport),
    ...signInServer(transport),
    ...switchesApi(transport),
    ...singleApi(transport),
    users: async (signal) => (await users.listUsers({}, { signal })).users.map(user),
    async createUser({ username, password, role }) {
      const created = await users.createUser({ username, password, role: apiRoles[role] });
      return user(needed(created.user));
    },
    waiting: async (signal) => (await users.listUsers({}, { signal })).waiting.map(waiting),
    letIn: async (waitingId, role) => user(needed((await users.letIn({ waitingId, role: apiRoles[role] })).user)),
    async turnAway(waitingId) {
      await users.turnAway({ waitingId });
    },
    async roleByGroup(userId, signal) {
      const { role, group, atSignIn } = await users.getRoleByGroup({ userId }, { signal });
      return { role: role === ApiRole.UNSPECIFIED ? undefined : readRole(role), group, atSignIn };
    },
    async leaveRoleToGroups(userId, revision) {
      await users.setUserRole({ userId, byGroup: true, revision });
    },
    removeLink: async (userId, newPassword, role, revision) => user(needed((await users.removeLink({ userId, newPassword, role: role && apiRoles[role], revision })).user)),
    becomeOwner: async (newPassword) => user(needed((await users.becomeOwner({ newPassword })).user)),
    async resetPassword(userId, newPassword) {
      await users.resetPassword({ userId, newPassword });
    },
    async userAccess(userId, signal) {
      const { access: made, servers } = await users.listUserAccess({ userId }, { signal });
      return { made: made.map(access), servers };
    },
    setUserRole: async (userId, role, revokeIds, revision) => (await users.setUserRole({ userId, role: apiRoles[role], revokeIds, revision })).left.map(access),
    disableUser: async (userId, revokeIds) => (await users.disableUser({ userId, revokeIds })).left.map(access),
    enableUser: async (userId) => user(needed((await users.enableUser({ userId })).user)),
    async removeUser(userId) {
      await users.removeUser({ userId });
    },
    async changes({ user, kind, action, object, from, until }, cursor, signal) {
      const page = await log.listAuditEntries(
        { userId: user, kind, actions: action ? [action] : [], objectId: object, from: from && timestampFromDate(from), until: until && timestampFromDate(until), cursor },
        { signal },
      );
      return { entries: page.entries.map(change), next: page.nextCursor || undefined, actions: page.actions };
    },
    undoMany: manyServer(transport).undoMany,
    keys: async (signal) => (await keys.listLookupKeys({}, { signal })).keys.map(key),
    async createKey({ name, spaces, perMinute, extras }) {
      const created = await keys.createLookupKey({ name, addressSpaceIds: spaces, perMinute, groups: extras.map((e) => groups[e]) });
      return { key: key(needed(created.key)), secret: created.secret };
    },
    async revokeKey(keyId) {
      await keys.revokeLookupKey({ keyId });
    },
    scriptKeys: async (signal) => (await scripts.listScriptKeys({}, { signal })).keys.map(scriptKey),
    async createScriptKey({ name, vulnerabilities, notes, expires }) {
      const created = await scripts.createScriptKey({ name, vulnerabilities, notes, expiresAt: expires && timestampFromDate(expires) });
      return { key: scriptKey(needed(created.key)), secret: created.secret };
    },
    async revokeScriptKey(keyId) {
      await scripts.revokeScriptKey({ keyId });
    },
    wakeScriptKey: async (keyId) => scriptKey(needed((await scripts.wakeScriptKey({ keyId })).key)),

    async network(signal) {
      const all = await settings.getSettings({}, { signal });
      return {
        sites: all.sites.map(site),
        spaces: all.addressSpaces.map(({ addressSpaceId, name, revision }) => ({ id: addressSpaceId, name, revision: revision || undefined })),
        ranges: all.ranges.map(range),
        exclusions: all.exclusions.map(exclusion),
        owned: all.ownedNetworks.map(({ cidr, note }) => ({ cidr, note })),
        macBlocks: all.macConventions.map(macBlock),
        commonPorts: all.commonPorts.map(({ site: at, tcp, udp, builtIn, revision }) => ({ revision: revision || undefined, site: at && { id: at.id, name: at.name }, tcp, udp, builtIn })),
        defaults: {
          attached: rangeSettings(needed(all.attachedDefaults), "attached"),
          routed: rangeSettings(needed(all.routedDefaults), "routed"),
        },
      };
    },
    async setCommonPorts(siteId, { tcp, udp }, revision) {
      await settings.setCommonPorts({ siteId, tcp, udp, revision });
    },
    async resetCommonPorts(siteId, revision) {
      await settings.setCommonPorts({ siteId, reset: true, revision });
    },
    createSite: async ({ name, spaceId }) => site(needed((await settings.createSite({ name, addressSpaceId: spaceId })).site)),
    updateSite: async (siteId, { name, spaceId }, revision) =>
      site(needed((await settings.updateSite({ siteId, name, addressSpaceId: spaceId, revision })).site)),
    async deleteSite(siteId) {
      await settings.deleteSite({ siteId });
    },
    async createSpace(name) {
      const { addressSpaceId, ...space } = needed((await settings.createAddressSpace({ name })).addressSpace);
      return { id: addressSpaceId, name: space.name };
    },
    async updateSpace(addressSpaceId, name, revision) {
      const space = needed((await settings.updateAddressSpace({ addressSpaceId, name, revision })).addressSpace);
      return { id: space.addressSpaceId, name: space.name };
    },
    async deleteSpace(addressSpaceId) {
      await settings.deleteAddressSpace({ addressSpaceId });
    },
    async checkRange(given, rangeId, signal) {
      const { sweepSeconds, portScan, eyeGuard, visitorNetwork } = await settings.checkRange({ rangeId, settings: writeRange(given) }, { signal });
      return { sweepSeconds, scans: portScans(portScan), guardLacks: eyeGuard && guardChange(eyeGuard), visitorNetwork: visitorNetwork || undefined };
    },
    createRange: async (given) => range(needed((await settings.createRange({ settings: writeRange(given) })).range)),
    async rangeOffers(signal) {
      const { offers, providerNetworks } = await settings.listRangeOffers({}, { signal });
      return { offers: offers.map(offer), provider: providerNetworks };
    },
    async dismissOffer(addressSpaceId, cidr) {
      await settings.dismissRangeOffer({ addressSpaceId, cidr });
    },
    async restoreOffer(addressSpaceId, cidr) {
      await settings.restoreRangeOffer({ addressSpaceId, cidr });
    },
    updateRange: async (rangeId, given, revision) =>
      range(needed((await settings.updateRange({ rangeId, settings: writeRange(given), revision })).range)),
    async deleteRange(rangeId) {
      await settings.deleteRange({ rangeId });
    },
    async previewExclusion(cidr, addressSpaceId, signal) {
      const { stopped, more } = await settings.previewExclusion({ cidr, addressSpaceId }, { signal });
      return { stopped: stopped.map((s) => ({ switch: { id: s.switch?.id ?? "", name: s.switch?.name ?? "" }, address: s.address, excluded: s.excluded })), more };
    },
    async everyPort(brief, signal) {
      const { available, enabled, answered, estimates, ranges, machines, printers, troubled, unscanned, neighbors, trial, trialUnknown, trialMissing, settingDiffers, standstill } = await settings.getEveryPort({ brief }, { signal });
      return {
        available,
        enabled,
        answered,
        estimates: estimates.map(({ addressSpace, devices, days, limit, workers, workersNeeded, connectionsPerHour, mostPerHour, problem, measured, mayBeRouted, silent }) => ({
          space: named(addressSpace), devices, days, limit: limits[limit], workers, workersNeeded, perHour: connectionsPerHour, mostPerHour, problem: problems[problem], measured, routed: mayBeRouted, silent,
        })),
        ranges: ranges.map(({ range, addressSpace, off, because }) => ({ id: range?.id ?? "", cidr: range?.name ?? "", space: named(addressSpace), off, because: because && named(because) })),
        machines: leftOut(machines),
        printers: leftOut(printers),
        troubled: leftOut(troubled),
        unscanned: leftOut(unscanned),
        neighbors,
        settingDiffers,
        trial: trial && { ...leftOut(trial), unknown: trialUnknown, missing: trialMissing.map(({ id, name }) => ({ id, name })) },
        standstill: standstill && {
          last: maybeDate(standstill.lastPartAt), whyNot: standstill.whyNot, because: standstill.because && named(standstill.because), next: maybeDate(standstill.nextAt),
        },
      };
    },
    async setEveryPort(enabled) {
      await settings.setWholeBlocks({ enabled });
    },
    async setRangeEveryPort(rangeId, off) {
      await settings.setRangeEveryPort({ rangeId, off });
    },
    createExclusion: async ({ cidr, spaceId, reason }) =>
      exclusion(needed((await settings.createExclusion({ cidr, addressSpaceId: spaceId, reason })).exclusion)),
    updateExclusion: async (exclusionId, { cidr, spaceId, reason }, revision) =>
      exclusion(needed((await settings.updateExclusion({ exclusionId, cidr, addressSpaceId: spaceId, reason, revision })).exclusion)),
    async deleteExclusion(exclusionId) {
      await settings.deleteExclusion({ exclusionId });
    },
    dhcp: async (signal) =>
      (await settings.listDhcpServers({}, { signal })).segments.map((s) => ({
        eye: { id: s.eye?.id ?? "", name: s.eye?.name ?? "" },
        site: { id: s.site?.id ?? "", name: s.site?.name ?? "" },
        interface: s.interface,
        cidrs: s.cidrs,
        learning: s.learning,
        servers: s.servers.map(dhcpServer),
        more: s.more,
        refused: s.refused > 0n && s.lastRefusedAt ? { times: Number(s.refused), last: timestampDate(s.lastRefusedAt) } : undefined,
      })),
    allowDhcpServer: async ({ eye, interface: iface }, server) => dhcpServer(needed((await settings.allowDhcpServer({ eyeId: eye.id, interface: iface, server })).server)),
    async removeDhcpServer({ eye, interface: iface }, server) {
      await settings.removeDhcpServer({ eyeId: eye.id, interface: iface, server });
    },
    async addOwned(cidr, note) {
      const added = needed((await settings.addOwnedNetwork({ cidr, note })).ownedNetwork);
      return { cidr: added.cidr, note: added.note };
    },
    async removeOwned(cidr) {
      await settings.removeOwnedNetwork({ cidr });
    },
    addMacBlock: async (prefix, note) => macBlock(needed((await settings.addMacConvention({ prefix, note })).macConvention)),
    async confirmClock(day) {
      await settings.confirmClock({ day });
    },
    async removeMacBlock(prefix) {
      await settings.removeMacConvention({ prefix });
    },
    async wifi(signal) {
      const { places } = await settings.listWifiNames({}, { signal });
      return places.map(({ name, site: at, vlan, vlanName, devicesNow, learned, accessPoints }) => ({ name, site: { id: at?.id ?? "", name: at?.name ?? "" }, vlan, vlanName, now: devicesNow, learned, points: accessPoints }));
    },
    addWifiName: async (siteId, vlan, name) => wifiName(needed((await settings.addWifiName({ siteId, vlan, name })).wifiName)),
    async removeWifiName(siteId, vlan, name) {
      await settings.removeWifiName({ siteId, vlan, name });
    },
    visitors: async (signal) => (await settings.listVisitorNetworks({}, { signal })).networks.map(visitorNetwork),
    async oldDevices(signal) {
      const { byAge, byHand, keptDays, randomizedDays, devices, forecasts, firstAt, countedFrom, ranAt, ranDeleted, deleted, mostAtOnce, paused, clock, incomplete, waiting } = await settings.forecastDeletion({}, { signal });
      return {
        byAge, byHand, keptDays, randomizedDays, devices: Number(devices), deleted: Number(deleted), mostAtOnce, incomplete, waiting: Number(waiting),
        first: firstAt && date(firstAt), countedFrom: countedFrom && date(countedFrom), ran: ranAt && { at: date(ranAt), deleted: ranDeleted },
        paused: paused.map(({ site, eye, since }) => ({ site: named(site), eye: named(eye), since: since && date(since) })),
        clock: clock && { day: clock.day, trusted: clock.trusted || undefined, days: clock.days, person: clock.person },
        forecasts: forecasts.map(({ at, goes, first, kept, alerted }) => ({ at: date(at), goes: Number(goes), first: first.map(named), kept: Number(kept), alerted: Number(alerted) })),
      };
    },
    async setDeletion(what) {
      await settings.setDeletion(what);
    },
    canMarkVisitors: async (signal) => (await settings.listVisitorNetworks({}, { signal })).canMark,
    async checkVisitors(addressSpaceId, cidr, signal) {
      const { visitors, ordinary, vlans, residents } = await settings.checkVisitorNetwork({ addressSpaceId, cidr }, { signal });
      return {
        visitors, ordinary, vlans,
        residents: residents.map(({ device, ip, vendor, type, firstSeenAt, perhapsGateway }) => ({ device: named(device), ip, vendor, type, firstSeen: date(firstSeenAt), perhapsGateway })),
      };
    },
    markVisitors: async (addressSpaceId, cidr, how, knownDeviceIds) =>
      visitorNetwork(needed((await settings.markVisitorNetwork({ addressSpaceId, cidr, ...how, knownDeviceIds })).network)),
    updateVisitors: async (visitorNetworkId, how, revision) => visitorNetwork(needed((await settings.updateVisitorNetwork({ visitorNetworkId, ...how, revision })).network)),
    async unmarkVisitors(visitorNetworkId) {
      await settings.unmarkVisitorNetwork({ visitorNetworkId });
    },

    eyes: async (signal) => (await eyes.listEyes({}, { signal })).eyes.map(eye),
    eye: async (eyeId, signal) => eye(needed((await eyes.getEye({ eyeId }, { signal })).eye)),
    updateEye: async (eyeId, { name, siteId, routedSpaceId, routedPacketsPerSecond }, revision) =>
      eye(needed((await eyes.updateEye({ eyeId, name, siteId, routedAddressSpaceId: routedSpaceId, routedPacketsPerSecond, revision })).eye)),
    async revokeEye(eyeId) {
      await eyes.revokeEye({ eyeId });
    },
    async collectNow(eyeId, rangeId) {
      const { started, alreadyRunning } = await eyes.collectNow({ eyeId, rangeId });
      return { started, running: alreadyRunning };
    },
    tokens: async (signal) => (await eyes.listEnrollmentTokens({}, { signal })).tokens.map(token),
    async createToken(who) {
      const forWhom = "eyeId" in who ? { case: "eyeId" as const, value: who.eyeId } : { case: "siteId" as const, value: who.siteId };
      const created = await eyes.createEnrollmentToken({ for: forWhom });
      return { token: token(needed(created.token)), secret: created.secret, serverUrl: created.serverUrl };
    },
    async revokeToken(tokenId) {
      await eyes.revokeEnrollmentToken({ tokenId });
    },

    cameraPictures: async (signal) => cameraPictures((await scans.getPictureSettings({}, { signal })).settings),
    allowCameraPictures: async (camerasAllowed) => cameraPictures((await scans.updatePictureSettings({ camerasAllowed })).settings),
    workers: async (signal) => (await workers.listWorkers({}, { signal })).workers.map(worker),
    scansBySite: async (signal) =>
      (await workers.listScansBySite({}, { signal })).sites.map((s) => ({
        site: s.site && named(s.site), devices: s.devices, scanned: s.scanned, waiting: s.waiting, waitingSince: maybeDate(s.waitingSince), underway: s.underway,
        byWorker: s.byWorker.map((b) => ({ worker: named(b.worker), devices: b.devices })), inCharge: s.inCharge.map(named), own: s.ownWorkers, ownSilentSince: maybeDate(s.ownSilentSince),
        standIn: s.standIn, nobodyIn: s.nobodyIn.map(named),
      })),
    async createWorker({ name, spaceIds, siteIds }) {
      return createdWorker(await workers.createWorker({ name, addressSpaceIds: spaceIds, siteIds }));
    },
    createWorkerToken: async (workerId) => createdWorker(await workers.createWorkerToken({ workerId })),
    updateWorker: async (workerId, { name, spaceIds, siteIds }, revision) =>
      worker(needed((await workers.updateWorker({ workerId, name, addressSpaceIds: spaceIds, sites: siteIds && { siteIds }, revision })).worker)),
    async revokeWorker(workerId) {
      await workers.revokeWorker({ workerId });
    },
  };
}

const date = (at?: Timestamp): Date => (at ? timestampDate(at) : new Date(0));
const maybeDate = (at?: Timestamp): Date | undefined => at && timestampDate(at);

function needed<T>(message: T | undefined): T {
  if (!message) throw new Error("the server's answer is missing what it's about");
  return message;
}

const limits: Partial<Record<EveryPortEstimate_Limit, t.EveryPortEstimate["limit"]>> = { [EveryPortEstimate_Limit.WORKERS]: "workers", [EveryPortEstimate_Limit.ROUTERS]: "routers" };
const problems: Partial<Record<EveryPortEstimate_Problem, t.EveryPortEstimate["problem"]>> = { [EveryPortEstimate_Problem.NO_WORKER]: "no_worker", [EveryPortEstimate_Problem.OLD_WORKER]: "old_worker" };
const leftOut = (from?: EveryPortLeftOut): t.LeftOut => ({ total: from?.total ?? 0, first: from?.devices.map(named) ?? [] });

const user = (from: ApiUser): t.User => ({
  id: from.userId,
  username: from.username,
  role: readRole(from.role),
  created: date(from.createdAt),
  lastSignedIn: maybeDate(from.lastSignedInAt),
  disabled: from.disabled,
  owner: from.owner,
  link: readLink(from.link),
  shutOut: from.shutOut || undefined,
  paused: from.paused || undefined,
  roleByGroup: from.roleByGroup || undefined,
  revision: from.revision || undefined,
  groupsThere: from.groupsThere || undefined,
  takeAdmin: from.takeAdmin || undefined,
});

const waiting = ({ waitingId, identity, username, firstSeenAt, lastSeenAt }: ApiWaiting): t.WaitingPerson => ({
  id: waitingId,
  identity: readIdentity(needed(identity)),
  username,
  firstSeen: date(firstSeenAt),
  lastSeen: date(lastSeenAt),
});

const change = (from: AuditEntry): t.ChangeEntry => ({
  id: from.entryId,
  at: date(from.at),
  by: from.by === AuditEntry_By.USER ? "user" : from.by === AuditEntry_By.HOST ? "host" : "nobody",
  user: from.user && { id: from.user.id, name: from.user.name },
  from: from.from,
  action: from.action,
  objectId: from.objectId,
  objectName: from.objectName,
  canUndo: from.canUndo || undefined,
  details: from.details.map(({ name, what }): t.ChangeDetail => {
    switch (what.case) {
      case "value":
        return { name, kind: "is", value: what.value };
      case "change":
        return { name, kind: "became", before: what.value.before, after: what.value.after };
      case "count":
        return { name, kind: "count", added: what.value.added, removed: what.value.removed };
      default:
        return { name, kind: "different" };
    }
  }),
});

const apiRoles: Record<t.Role, ApiRole> = { viewer: ApiRole.VIEWER, member: ApiRole.MEMBER, admin: ApiRole.ADMIN };

const accessKinds: Partial<Record<UserAccess_Kind, t.UserAccess["kind"]>> = {
  [UserAccess_Kind.LOOKUP_KEY]: "key",
  [UserAccess_Kind.SCRIPT_KEY]: "key",
  [UserAccess_Kind.EYE_TOKEN]: "eye_token",
  [UserAccess_Kind.WORKER_TOKEN]: "worker_token",
};

const access = (from: ApiAccess): t.UserAccess => ({
  id: from.id,
  kind: accessKinds[from.kind] ?? "other",
  name: from.name,
  created: date(from.createdAt),
  lastUsed: maybeDate(from.lastUsedAt),
  expires: maybeDate(from.expiresAt),
  paused: from.paused || undefined,
  takesAdmin: from.takesAdmin || undefined,
});

const groups: Record<t.KeyExtra, LookupGroup> = { services: LookupGroup.SERVICES, vulnerabilities: LookupGroup.VULNERABILITIES };

const key = (from: ApiKey): t.LookupKey => ({
  id: from.keyId,
  name: from.name,
  spaces: from.addressSpaces.map(({ id, name }) => ({ id, name })),
  perMinute: from.perMinute,
  extras: (Object.keys(groups) as t.KeyExtra[]).filter((e) => from.groups.includes(groups[e])),
  created: date(from.createdAt),
  lastUsed: maybeDate(from.lastUsedAt),
  revoked: maybeDate(from.revokedAt),
  paused: from.paused || undefined,
});

const scriptKey = ({ keyId, name, vulnerabilities, notes, ...from }: ApiScriptKey): t.ScriptKey => ({
  id: keyId,
  name,
  vulnerabilities,
  notes,
  created: date(from.createdAt),
  lastUsed: maybeDate(from.lastUsedAt),
  lastFrom: from.lastUsedFrom || undefined,
  revoked: maybeDate(from.revokedAt),
  expires: maybeDate(from.expiresAt),
  sleeps: date(from.sleepsAt),
  paused: from.paused || undefined,
});

const named = (from?: ApiNamed): t.Named => ({ id: from?.id ?? "", name: from?.name ?? "" });

const site = (from: ApiSite): t.Site => ({ revision: from.revision || undefined, id: from.siteId, name: from.name, space: named(from.addressSpace) });

const wifiName = ({ site: at, vlan, name }: ApiWifiName): t.WifiName => ({ site: { id: at?.id ?? "", name: at?.name ?? "" }, vlan, name });
const visitorNetwork = (from: ApiVisitorNetwork): t.VisitorNetwork => ({
  revision: from.revision || undefined, id: from.visitorNetworkId, space: named(from.addressSpace), cidr: from.cidr, vlans: from.vlans, scan: from.scan, askNames: from.askNames,
  marked: date(from.markedAt), reviewed: from.reviewed, eyes: from.eyes.map(named), now: from.now, week: from.thisWeek, cameSince: from.cameSince,
});
const macBlock = ({ prefix, note, builtIn }: ApiMacConvention): t.MacBlock => ({ prefix, note, builtIn });

const dhcpServer = (from: ApiDhcpServer): t.DhcpServer => ({
  server: from.server,
  allowed: from.allowed,
  first: from.firstHeardAt && timestampDate(from.firstHeardAt),
  last: from.lastHeardAt && timestampDate(from.lastHeardAt),
});

const exclusion = (from: ApiExclusion): t.Exclusion => ({
  id: from.exclusionId,
  revision: from.revision || undefined,
  cidr: from.cidr,
  space: from.addressSpace && named(from.addressSpace),
  reason: from.reason,
});

function range(from: ApiRange): t.Range {
  const { lastSweep: sweep } = from;
  return {
    id: from.rangeId,
    revision: from.revision || undefined,
    settings: rangeSettings(needed(from.settings), "attached"),
    eye: named(from.eye),
    site: named(from.site),
    space: named(from.addressSpace),
    sweepSeconds: from.sweepSeconds,
    scans: portScans(from.portScan),
    guardLacks: from.eyeGuard && guardChange(from.eyeGuard),
    lastSweep: sweep && {
      finished: date(sweep.finishedAt),
      // Without a reason, it still didn't count.
      problem: sweep.ok ? undefined : sweep.problem || "it didn't cover the whole range",
      lastOk: maybeDate(sweep.lastOkAt),
      blanketResponder: sweep.blanketResponder,
    },
  };
}

const doubts: Partial<Record<RangeOffer_Doubt, t.OfferDoubt>> = {
  [RangeOffer_Doubt.PROVIDER]: "provider",
  [RangeOffer_Doubt.SIZE]: "size",
  [RangeOffer_Doubt.EXCLUSION]: "exclusion",
  [RangeOffer_Doubt.SAME_NETWORK]: "same_network",
  [RangeOffer_Doubt.HOST]: "host",
  [RangeOffer_Doubt.TOO_MUCH]: "too_much",
};

const offer = (from: ApiRangeOffer): t.RangeOffer => ({
  settings: rangeSettings(needed(from.settings), "routed"),
  router: named(from.router),
  interface: from.interface,
  alias: from.alias,
  vlan: from.vlan || undefined,
  vlanName: from.vlanName,
  addresses: from.addresses,
  eye: named(from.eye),
  space: named(from.addressSpace),
  chosen: from.chosen,
  doubts: from.doubts.map((d) => doubts[d] ?? "unknown"),
  scans: portScans(from.portScan),
  guardLacks: from.eyeGuard && guardChange(from.eyeGuard),
  dismissed: maybeDate(from.dismissedAt),
});

const scanStates: Partial<Record<PortScan_State, t.PortScan["state"]>> = {
  [PortScan_State.SCANNED]: "scanned",
  [PortScan_State.OFF]: "off",
  [PortScan_State.NO_WORKER]: "no_worker",
  [PortScan_State.NO_WORKER_AT_SITE]: "no_worker_at_site",
  [PortScan_State.WAITS_FOR_GUARD]: "waits_for_guard",
  [PortScan_State.WORKER_OFFLINE]: "worker_offline",
  [PortScan_State.GUARDED]: "guarded",
  [PortScan_State.PARTLY]: "partly",
  [PortScan_State.EXCLUDED]: "excluded",
};

const portScans = (from?: ApiPortScan): t.PortScan => ({
  state: (from && scanStates[from.state]) ?? "unknown",
  worker: from?.worker && named(from.worker),
  change: from?.change && guardChange(from.change),
});

const guardChanges: Partial<Record<GuardChange_Kind, t.GuardChange["kind"]>> = {
  [GuardChange_Kind.WORKER_VLAN]: "worker_vlan",
  [GuardChange_Kind.WORKER_ROUTED]: "worker_routed",
  [GuardChange_Kind.EYE_VLAN]: "eye_vlan",
  [GuardChange_Kind.EYE_MANAGEMENT]: "eye_management",
};

function guardChange({ kind: from, host, interface: name, network, canAllow, addresses }: ApiGuardChange): t.GuardChange | undefined {
  const kind = guardChanges[from];
  return kind && { kind, host, interface: name, network, canAllow, addresses: addresses && { agent: addresses.agent, nats: addresses.nats } };
}

/** The defaults may come without anything set about how the eye gets there. */
function rangeSettings(from: ApiRangeSettings, kind: "attached" | "routed"): t.RangeSettings {
  const { eyeId, cidr, siteId, addressSpaceId, reach, reverseDns, resolvers, packetsPerSecond, skipPortScan } = from;
  return {
    eyeId,
    cidr,
    siteId,
    spaceId: addressSpaceId,
    reach: readReach(reach, kind),
    reverseDns,
    resolvers,
    packetsPerSecond,
    portScan: !skipPortScan,
  };
}

function readReach(reach: ApiRangeSettings["reach"], kind: "attached" | "routed"): t.Attached | t.Routed {
  if ((reach.case ?? kind) === "routed") {
    const { anchor = "", sweepMinutes = 0, tcpPorts = [] } = reach.case === "routed" ? reach.value : {};
    return { kind: "routed", anchor, sweepMinutes, tcpPorts };
  }
  const attached = reach.case === "attached" ? reach.value : undefined;
  return {
    kind: "attached",
    interface: attached?.interface ?? "",
    sweepMinutes: attached?.sweepMinutes ?? 0,
    refreshMinutes: attached?.refreshMinutes ?? 0,
    ipv6ProbeMinutes: attached?.ipv6ProbeMinutes ?? 0,
    neighborTableMinutes: attached?.neighborTableMinutes ?? 0,
    listen: attached?.listen ?? [],
    askMinutes: attached?.askMinutes ?? 0,
  };
}

function writeRange({ spaceId, portScan, reach: { kind, ...reach }, ...settings }: t.RangeSettings) {
  return { ...settings, skipPortScan: !portScan, addressSpaceId: spaceId, reach: { case: kind, value: reach } as { case: "attached"; value: Omit<t.Attached, "kind"> } | { case: "routed"; value: Omit<t.Routed, "kind"> } };
}

const eyeStates: Partial<Record<ApiEyeState, t.EyeState>> = {
  [ApiEyeState.UNSPECIFIED]: "waiting",
  [ApiEyeState.WAITING]: "waiting",
  [ApiEyeState.ONLINE]: "online",
  [ApiEyeState.DEGRADED]: "degraded",
  [ApiEyeState.OFFLINE]: "offline",
  [ApiEyeState.REVOKED]: "revoked",
};

const eye = (from: ApiEye): t.Eye => ({
  revision: from.revision || undefined,
  id: from.eyeId,
  name: from.name,
  site: named(from.site),
  routedSpace: named(from.routedAddressSpace),
  routedPacketsPerSecond: from.routedPacketsPerSecond,
  // One that this app doesn't know is worth a look.
  state: eyeStates[from.state] ?? "degraded",
  problems: from.problems,
  lastHeard: maybeDate(from.lastHeardAt),
  enrolled: maybeDate(from.enrolledAt),
  revoked: maybeDate(from.revokedAt),
  ranges: from.ranges,
  version: from.softwareVersion,
  started: maybeDate(from.startedAt),
  clockAheadSeconds: from.clockAheadSeconds,
  upToDate: from.appliedConfigVersion === from.newestConfigVersion,
  status: from.status && status(from.status),
  speaksForOthers: from.speaksForOthers.map(speaker),
  unapproved: from.unapproved,
  switchLogins: from.switchLogins,
});

function status({ guard, collectors, backlog, conntrack }: ApiEyeStatus): t.EyeStatus {
  return {
    guard: {
      state: guard?.state ?? "missing",
      problem: guard?.problem ?? "",
      checked: maybeDate(guard?.checkedAt),
      vlanInterfaces: guard?.vlanInterfaces ?? [],
      managementInterfaces: guard?.managementInterfaces ?? [],
    },
    collectors: collectors.map(collector),
    backlog: {
      messages: Number(backlog?.messages ?? 0),
      bytes: Number(backlog?.bytes ?? 0),
      maxBytes: Number(backlog?.maxBytes ?? 0),
      oldest: maybeDate(backlog?.oldestAt),
      dropped: Number(backlog?.dropped ?? 0),
      problem: backlog?.problem ?? "",
    },
    conntrack: conntrack && { entries: Number(conntrack.entries), max: Number(conntrack.max) },
  };
}

const token = (from: ApiToken): t.EnrollmentToken => ({
  id: from.tokenId,
  site: named(from.site),
  eye: from.eye && named(from.eye),
  created: date(from.createdAt),
  expires: date(from.expiresAt),
});

const workerStates: Partial<Record<ApiWorkerState, t.WorkerState>> = {
  // Newer than this page. It needs a look, and offline gets one.
  [ApiWorkerState.UNSPECIFIED]: "offline",
  [ApiWorkerState.NOT_ENROLLED]: "not_enrolled",
  [ApiWorkerState.WAITING]: "waiting",
  [ApiWorkerState.ONLINE]: "online",
  [ApiWorkerState.OFFLINE]: "offline",
  [ApiWorkerState.REVOKED]: "revoked",
};

const cameraPictures = (from?: PictureSettings): t.CameraPictures => ({
  allowed: from?.camerasAllowed ?? false,
  unavailable: from?.camerasUnavailable ?? false,
  by: from?.by && { id: from.by.id, name: from.by.name },
  at: from?.at && date(from.at),
});

const worker = (from: ApiWorker): t.Worker => ({
  revision: from.revision || undefined,
  id: from.workerId,
  name: from.name,
  spaces: from.addressSpaces.map(named),
  sites: from.sites.map(named),
  ignoresSites: from.ignoresSites || undefined,
  waitsForGuard: from.waitsForGuard || undefined,
  siteByItself: from.siteByItself || undefined,
  followsGuard: from.followsGuard || undefined,
  partly: from.partly.length > 0 ? from.partly.map(({ site, reached, networks }) => ({ site: named(site), reached, networks })) : undefined,
  state: workerStates[from.state] ?? "offline",
  lastHeard: maybeDate(from.lastHeardAt),
  enrolled: maybeDate(from.enrolledAt),
  revoked: maybeDate(from.revokedAt),
  version: from.softwareVersion,
  scanning: from.scanning,
  tokenExpires: maybeDate(from.tokenExpiresAt),
  suspended: maybeDate(from.suspendedUntil),
  otherName: from.suspendedForOtherName || undefined,
  tooOld: from.tooOld,
  unguarded: from.guardProblem || undefined,
  guardCanAllow: from.guardCanAllow || undefined,
  guardAddresses: from.guardAddresses && { agent: from.guardAddresses.agent, nats: from.guardAddresses.nats },
});

function createdWorker(from: { worker?: ApiWorker; token?: WorkerToken }): t.CreatedWorker {
  const { secret, serverUrl, expiresAt } = needed(from.token);
  return { worker: worker(needed(from.worker)), secret, serverUrl, expires: date(expiresAt) };
}
