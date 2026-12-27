import { pageChange } from "../../search/parts/PageChange";
import { siteChange } from "../../search/parts/SiteChange";
import type { MessageInitShape } from "@bufbuild/protobuf";
import type { Timestamp } from "@bufbuild/protobuf/wkt";
import { timestampDate, timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import {
  AlertRuleMode,
  AlertRuleService,
  type AlertRule as ApiRule,
  type RuleMatch as ApiMatch,
} from "../../../gen/panoptes/api/v1/alert_rule_pb";
import { EventReason, EventService, type Event as ApiEvent, type Event_ServicePlace, type Event_Vulnerability } from "../../../gen/panoptes/api/v1/event_pb";
import {
  ChannelSettingsSchema,
  DeliveryState,
  EmailSettings_Security as Security,
  NotificationService,
  RandomMacPolicy,
  type Channel as ApiChannel,
  type ChannelSettings as ApiSettings,
  type Delivery as ApiDelivery,
  type Trigger as ApiTrigger,
} from "../../../gen/panoptes/api/v1/notification_pb";
import type { Named as ApiNamed } from "../../../gen/panoptes/api/v1/search_pb";
import { move, portRef, switchOnPort } from "../../search/data/networkServer";
import { contest, gateway } from "../../search/data/server";
import type * as t from "./types";

/** Asks the server. This is the only place that knows the messages it speaks in. */
export function serverApi(transport: Transport): t.MonitorApi {
  const events = createClient(EventService, transport);
  const notifications = createClient(NotificationService, transport);
  const rules = createClient(AlertRuleService, transport);
  return {
    async events({ type, types = [], siteId, deviceId, from, until, hideBaseline, atOnce }, cursor, signal) {
      const page = await events.listEvents(
        {
          types: type ? [type] : types,
          siteIds: siteId ? [siteId] : [],
          deviceId,
          from: from && timestampFromDate(from),
          until: until && timestampFromDate(until),
          hideBaseline,
          pageSize: atOnce,
          cursor,
        },
        { signal },
      );
      return { events: page.events.map(event), next: page.nextCursor || undefined, types: page.types };
    },

    async countEvents({ type, types = [], siteId, deviceId, hideBaseline }, { from, seconds, count }, signal) {
      const request = { types: type ? [type] : types, siteIds: siteId ? [siteId] : [], deviceId, hideBaseline, from: timestampFromDate(from), stepSeconds: seconds, steps: count };
      return (await events.countEvents(request, { signal })).counts;
    },

    async notifications(signal) {
      const { channels, triggers } = await notifications.getNotifications({}, { signal });
      return { channels: channels.map(channel), triggers: triggers.map(trigger) };
    },
    createChannel: async (settings, secret) =>
      channel(needed((await notifications.createChannel({ settings: writeSettings(settings), secret })).channel)),
    updateChannel: async (channelId, settings, secret, revision) =>
      channel(needed((await notifications.updateChannel({ channelId, settings: writeSettings(settings), secret, revision })).channel)),
    async deleteChannel(channelId) {
      await notifications.deleteChannel({ channelId });
    },
    testChannel: async (channelId) => (await notifications.testChannel({ channelId })).deliveries.map(delivery),
    async subscribe(trigger, to, revision) {
      await notifications.setSubscriptions({ trigger, revision, subscriptions: to.map(writeSubscription) });
    },
    rules: async (signal) => (await rules.listAlertRules({}, { signal })).rules.map(rule),
    createRule: async (settings) => rule(needed((await rules.createAlertRule({ settings: writeRule(settings) })).rule)),
    updateRule: async (alertRuleId, settings, revision) => rule(needed((await rules.updateAlertRule({ alertRuleId, settings: writeRule(settings), revision })).rule)),
    async deleteRule(alertRuleId) {
      await rules.deleteAlertRule({ alertRuleId });
    },
    async previewRule(savedSearchId, ignored, signal) {
      const found = await rules.previewAlertRule({ savedSearchId, ignored: ignored.map(writeIgnored) }, { signal });
      return {
        services: found.services,
        matches: found.matches,
        ignored: found.ignored,
        examples: found.examples.map((m) => match(m, found.services)),
        incomplete: found.incompleteDevices,
      };
    },
    async deliveries({ state, channelId }, cursor, signal) {
      const states = state ? [apiStates[state]] : [];
      const page = await notifications.listDeliveries({ states, channelId, cursor }, { signal });
      return { deliveries: page.deliveries.map(delivery), next: page.nextCursor || undefined };
    },
    async retry({ channel, alertId, target }) {
      await notifications.retryDeliveries({ channelId: channel.id, alertId, target });
    },
  };
}

const date = (at?: Timestamp): Date => (at ? timestampDate(at) : new Date(0));
const maybeDate = (at?: Timestamp): Date | undefined => at && timestampDate(at);
const named = (from?: ApiNamed): t.Named => ({ id: from?.id ?? "", name: from?.name ?? "" });
const maybeNamed = (from?: ApiNamed): t.Named | undefined => from && named(from);

function needed<T>(message: T | undefined): T {
  if (!message) throw new Error("the server's answer is missing what it's about");
  return message;
}

const quietReasons: Partial<Record<EventReason, t.QuietReason>> = {
  [EventReason.FIRST_LOOK]: "first_look",
  [EventReason.FIRST_SCAN]: "first_scan",
  [EventReason.NEW_DATA]: "new_data",
  [EventReason.NEW_RULES]: "new_rules",
  [EventReason.VISITOR]: "visitor",
  [EventReason.UPDATE]: "update",
  [EventReason.ONLY_SIGNED_IN]: "only_signed_in",
  [EventReason.OTHER_SITE]: "other_site",
  [EventReason.ONLY_POSSIBLE]: "only_possible",
};

const event = (from: ApiEvent): t.Event => ({
  id: from.eventId,
  type: from.type,
  at: date(from.occurredAt),
  baseline: from.baseline,
  quietBecause: quietReasons[from.quietBecause],
  device: from.device && named(from.device),
  site: from.site && named(from.site),
  detail: detail(from.detail),
});

/** Why an eye is gone for good. */
const leaving = ["revoked", "silent", "unassigned"] as const;

function detail(from: ApiEvent["detail"]): t.EventDetail | undefined {
  switch (from.case) {
    case "ipChanged":
      return { kind: "ip_changed", from: from.value.oldIp, to: from.value.newIp, space: named(from.value.addressSpace) };
    case "ipConflict":
      return { kind: "ip_conflict", ip: from.value.ip, space: named(from.value.addressSpace), ...contest(from.value) };
    case "hostnameChanged":
      return { kind: "hostname_changed", from: from.value.from, to: from.value.to };
    case "classified":
      return { kind: "classified", from: from.value.from, to: from.value.to };
    case "whoseChanged":
      return { kind: "whose", ownership: from.value.ownership, before: from.value.oldOwnership, account: from.value.account, accountBefore: from.value.oldAccount };
    case "gateway": {
      const { ip, addressSpace, eye, interface: iface, saidBy, pluggedIn } = from.value;
      if (!from.value.gateway) return undefined;
      return { kind: "gateway", ip, space: named(addressSpace), gateway: gateway(from.value.gateway), eye: named(eye), interface: iface, saidBy, pluggedIn: portRef(pluggedIn) };
    }
    case "lastWatch": {
      const { eye, reason, leftAt, devices } = from.value;
      return { kind: "last_watch", eye: named(eye), reason: leaving.find((r) => r === reason) ?? "other", left: date(leftAt), devices };
    }
    case "disagreement": {
      const { eyes, addresses, names, ip, devices, since } = from.value;
      return { kind: "disagreement", eyes: eyes.map(named), addresses, names, ip, devices: devices.map(named), since: date(since) };
    }
    case "claimedHost":
      return { kind: "claimed_host", interface: from.value.interface, mac: from.value.mac, device: named(from.value.device), pluggedIn: portRef(from.value.pluggedIn) };
    case "rogueDhcp":
      return { kind: "rogue_dhcp", server: from.value.server, eye: named(from.value.eye), interface: from.value.interface, cidr: from.value.cidr, allowed: from.value.allowed };
    case "appeared":
      return from.value.visitorSince && { kind: "joined", visitorSince: date(from.value.visitorSince) };
    case "returned":
      return { kind: "returned", since: date(from.value.lastSeenAt) };
    case "stale":
      return { kind: "stale", lastSeen: date(from.value.lastSeenAt), unwatchedBy: from.value.unwatchedBy.map(named) };
    case "macConflict":
      return { kind: "mac_conflict", mac: from.value.mac, spaces: from.value.addressSpaces.map(named) };
    case "edited":
      return { kind: "edited", by: from.value.by || undefined, fields: from.value.fields };
    case "merged":
      return { kind: "merged", other: from.value.deviceId };
    case "notificationFailed":
      return { kind: "notification_failed", channel: named(from.value.channel), error: from.value.error };
    case "eyes": {
      const { eyes, lastHeardAt, wholeSite, stillOffline } = from.value;
      return { kind: "eyes", eyes: eyes.map(named), lastHeard: maybeDate(lastHeardAt), wholeSite, stillOffline: stillOffline.map(named) };
    }
    case "overrun": {
      const { eye, switch: device, refused, early, loudestMac, loudestPercent, allInterfaces } = from.value;
      return {
        kind: "overrun",
        of: from.value.kind === "overheard" || from.value.kind === "sent" || from.value.kind === "new_addresses" || from.value.kind === "changes" ? from.value.kind : "new_devices",
        eye: named(eye),
        interface: from.value.interface,
        device: device && named(device),
        everywhere: allInterfaces,
        refused: Number(refused),
        early,
        loudest: loudestMac ? { mac: loudestMac, percent: loudestPercent } : undefined,
        changes: from.value.kind === "changes" ? { count: Number(from.value.changes), hosts: from.value.hosts } : undefined,
      };
    }
    case "bus": {
      const { stream, percent, subject, attempts } = from.value;
      return { kind: "bus", stream, percent, subject, attempts };
    }
    case "guard":
      return { kind: "guard", lastLooked: maybeDate(from.value.lastLookedAt) };
    case "workerGuard":
      return { kind: "worker_guard", worker: named(from.value.worker), problem: from.value.problem, since: maybeDate(from.value.since) };
    case "signinGuessing": {
      const { mac, names, account, devices, nas, wifi } = from.value;
      return { kind: "guessing", mac, names, account, devices, at: nas, wifi };
    }
    case "gearQuestion":
      return { kind: "gear", network: from.value.network, cause: from.value.cause, gear: from.value.gear.map(({ address, name, why }) => ({ address, name, why })), total: from.value.total, why: from.value.why, help: from.value.help };
    case "portErrors":
      return { kind: "port_errors", switch: named(from.value.switch), ports: from.value.ports.map(({ port, errors, damaged, since }) => ({ port, errors: Number(errors), damaged: Number(damaged), since: date(since) })), total: from.value.total };
    case "portPower":
      return { kind: "port_power", switch: named(from.value.switch), units: from.value.units.map(({ unit, usedWatts, capacityWatts }) => ({ unit, used: usedWatts, capacity: capacityWatts })), ports: from.value.ports, total: from.value.total };
    case "shutOut":
      return { kind: "shut_out", worker: named(from.value.worker), devices: from.value.devices, since: date(from.value.since) };
    case "roundsStopped":
      return { kind: "rounds_stopped", cidr: from.value.cidr, worker: named(from.value.worker), devices: from.value.devices, until: maybeDate(from.value.until) };
    case "dhcpNetwork":
      return { kind: "dhcp_network", network: from.value.network, taken: from.value.inUse, all: from.value.inUse + from.value.free, rangeId: from.value.rangeId };
    case "roundsOff":
      return { kind: "rounds_off", usualScans: from.value.usualScans, times: from.value.times, until: maybeDate(from.value.until) };
    case "unread":
      return { kind: "unread", switch: maybeNamed(from.value.switch), why: from.value.why, help: from.value.help, since: maybeDate(from.value.since) };
    case "ruleTrouble":
      return { kind: "rule_trouble", rules: from.value.rules.map((r) => ({ rule: named(r.alertRule), problem: r.problem })) };
    case "suspended": {
      const { eye, worker, until, messagesPerSecond, bytesPerSecond, heartbeats, otherName } = from.value;
      return {
        kind: "suspended",
        eye: eye && named(eye),
        worker: worker && named(worker),
        until: date(until),
        messages: messagesPerSecond,
        bytes: Number(bytesPerSecond),
        heartbeats,
        otherName,
      };
    }
    case "searchTrouble": {
      const { problem, devices, missing, old, extra, again } = from.value;
      return { kind: "search_trouble", problem, devices: Number(devices), missing: Number(missing), old: Number(old), extra: Number(extra), again: Number(again) };
    }
    case "disk": {
      const { holds, percent, urgent, daysLeft, fastest, loudEyes } = from.value;
      return { kind: "disk", holds: [...holds], percent, urgent, daysLeft, fastest, loudEyes: loudEyes.map(named) };
    }
    case "oldDevices":
      return { kind: "old_devices", devices: Number(from.value.devices), at: date(from.value.at) };
    case "service":
      return { kind: "service", place: place(from.value) };
    case "certChanged": {
      const { service, oldName, newName, expiresAt } = from.value;
      return { kind: "cert_changed", place: place(service), from: oldName, to: newName, expires: maybeDate(expiresAt) };
    }
    case "certExpiring": {
      const { service, name, expiresAt } = from.value;
      return { kind: "cert_expiring", place: place(service), name, expires: maybeDate(expiresAt) };
    }
    case "pageChanged":
      return pageChange(from.value);
    case "siteChanged":
      return siteChange(from.value);
    case "hostkeyChanged": {
      const { service, oldFingerprint, newFingerprint } = from.value;
      return { kind: "hostkey_changed", place: place(service), from: oldFingerprint, to: newFingerprint };
    }
    case "moved":
    case "vlanChanged":
    case "newOnPort":
      return { kind: "moved", move: move(from.value) };
    case "switchOnPort":
      return { kind: "switch_on_port", ...switchOnPort(from.value) };
    case "vulnerabilities":
      return { kind: "vulnerabilities", worst: from.value.vulnerabilities.map(vulnerability), total: from.value.total };
    case "ruleMatched": {
      const { alertRule, matches, total } = from.value;
      return { kind: "rule_matched", rule: named(alertRule), matches: matches.map((m) => match(m, m.port !== 0)), total };
    }
    default:
      return undefined;
  }
}

const vulnerability = ({ cveId, severity, epss, services, software, passedOn }: Event_Vulnerability): t.Vulnerability => ({
  id: cveId,
  severity: severity === "unknown" ? "" : severity,
  epss,
  passedOn: passedOn || undefined,
  software: [...new Set([software, ...services.map((s) => `${s.product} ${s.version}`.trim())].filter(Boolean))],
});

const place = (at?: Event_ServicePlace): t.ServicePlace => ({
  ip: at?.ip ?? "",
  space: named(at?.addressSpace),
  port: at?.port ?? 0,
  transport: at?.transport ?? "",
  protocol: at?.protocol ?? "",
  silent: at?.silent || undefined,
  passedOn: at?.passedOn || undefined,
});

const channel = ({ channelId, settings, hasSecret, health, revision }: ApiChannel): t.Channel => ({
  revision: revision || undefined,
  id: channelId,
  settings: { name: settings?.name ?? "", enabled: settings?.enabled ?? false, target: target(settings?.kind) },
  hasSecret,
  lastDelivered: maybeDate(health?.lastDeliveredAt),
  failingSince: maybeDate(health?.failingSince),
  lastError: health?.lastError ?? "",
  warnings: health?.warnings ?? [],
});

function target(kind: ApiSettings["kind"] | undefined): t.ChannelSettings["target"] {
  switch (kind?.case) {
    case "webhook":
      return { kind: "webhook", url: kind.value.url, plainHttp: kind.value.allowPlainHttp };
    case "email": {
      const { host, port, security, username, from, recipients } = kind.value;
      return { kind: "email", host, port, security: security === Security.STARTTLS ? "starttls" : "tls", username, from, recipients };
    }
    case "matrix":
      return { kind: "matrix", rooms: kind.value.roomIds, allowedUsers: kind.value.allowedUserIds };
    case "slack":
    case "teams":
      return { kind: kind.case };
    default:
      throw new Error("the server has a kind of channel that this page doesn't know. Reload it to get the newest one");
  }
}

function writeSettings({ name, enabled, target }: t.ChannelSettings): MessageInitShape<typeof ChannelSettingsSchema> {
  switch (target.kind) {
    case "webhook":
      return { name, enabled, kind: { case: "webhook", value: { url: target.url, allowPlainHttp: target.plainHttp } } };
    case "email": {
      const { host, port, username, from, recipients } = target;
      const security = target.security === "starttls" ? Security.STARTTLS : Security.TLS;
      return { name, enabled, kind: { case: "email", value: { host, port, security, username, from, recipients } } };
    }
    case "matrix":
      return { name, enabled, kind: { case: "matrix", value: { roomIds: target.rooms, allowedUserIds: target.allowedUsers } } };
    case "slack":
    case "teams":
      return { name, enabled, kind: { case: target.kind, value: {} } };
  }
}

const policies: Record<t.Randomized, RandomMacPolicy> = {
  digest: RandomMacPolicy.DIGEST,
  alert: RandomMacPolicy.ALERT,
  ignore: RandomMacPolicy.IGNORE,
};

const randomized = (policy: RandomMacPolicy): t.Randomized =>
  policy === RandomMacPolicy.ALERT ? "alert" : policy === RandomMacPolicy.IGNORE ? "ignore" : "digest";

const trigger = (from: ApiTrigger): t.Trigger => ({
  revision: from.revision || undefined,
  id: from.trigger,
  name: from.name || from.trigger,
  ruleId: from.alertRuleId || undefined,
  perDevice: from.hasRandomMacPolicy,
  hasRoaming: from.hasRoaming,
  hasPorts: from.hasPorts,
  to: from.subscriptions.map(({ channelId, allSites, siteIds, randomMacs, includeRoaming, ports }) => ({
    channelId,
    siteIds: allSites ? undefined : siteIds,
    randomized: randomized(randomMacs),
    roaming: from.hasRoaming ? includeRoaming : undefined,
    ports: from.hasPorts ? ports.map(({ switchId, infrastructureDeviceId, port }) => ({ switchId, infrastructureDeviceId: infrastructureDeviceId || undefined, port })) : undefined,
  })),
});

const writeSubscription = ({ channelId, siteIds, randomized, roaming, ports }: t.Subscription) => ({
  channelId,
  allSites: siteIds === undefined,
  siteIds,
  randomMacs: policies[randomized],
  includeRoaming: roaming,
  ports,
});

const apiStates: Record<t.DeliveryState, DeliveryState> = {
  waiting: DeliveryState.WAITING,
  delivered: DeliveryState.DELIVERED,
  failed: DeliveryState.FAILED,
  cancelled: DeliveryState.CANCELLED,
};

const deliveryStates: Partial<Record<DeliveryState, t.Delivery["state"]>> = {
  [DeliveryState.UNSPECIFIED]: "waiting",
  [DeliveryState.WAITING]: "waiting",
  [DeliveryState.DELIVERED]: "delivered",
  [DeliveryState.FAILED]: "failed",
  [DeliveryState.CANCELLED]: "cancelled",
};

const delivery = (from: ApiDelivery): t.Delivery => ({
  alertId: from.alertId,
  channel: named(from.channel),
  target: from.target,
  title: from.title,
  digest: from.digest,
  state: deliveryStates[from.state] ?? "waiting",
  created: date(from.createdAt),
  next: maybeDate(from.nextAttemptAt),
  attempts: from.attempts,
  statusCode: from.statusCode,
  error: from.error,
});

const rule = (from: ApiRule): t.Rule => {
  const { name = "", savedSearchId = "", mode, repeatHours = 0, enabled = false, ignored = [] } = from.settings ?? {};
  return {
    id: from.alertRuleId,
    revision: from.revision || undefined,
    settings: {
      name,
      searchId: savedSearchId,
      mode: mode === AlertRuleMode.EVERY_TIME ? "every_time" : "new",
      repeatHours,
      enabled,
      ignored: ignored.map(({ ip, port, note, addressSpace }) => ({ ip, port, note, space: maybeNamed(addressSpace) })),
    },
    search: named(from.savedSearch),
    trigger: from.trigger,
    checked: maybeDate(from.checkedAt),
    matches: from.matches,
    lastMatched: maybeDate(from.lastMatchedAt),
    problem: from.problem || undefined,
    incomplete: from.incompleteDevices,
  };
};

const writeRule = ({ name, searchId, mode, repeatHours, enabled, ignored }: t.RuleSettings) => ({
  name,
  savedSearchId: searchId,
  mode: mode === "every_time" ? AlertRuleMode.EVERY_TIME : AlertRuleMode.NEW,
  repeatHours,
  enabled,
  ignored: ignored.map(writeIgnored),
});

const writeIgnored = ({ ip, port, note, space }: t.Ignored) => ({ ip, port, note, addressSpace: space });

const match = ({ device, ip, addressSpace, port, transport, protocol, readingLabel, readingValue, observedAt, restoredAt }: ApiMatch, service: boolean): t.RuleMatch => ({
  device: named(device),
  ip,
  space: maybeNamed(addressSpace),
  service: service ? { port, transport, protocol } : undefined,
  reading: observedAt ? { label: readingLabel, value: readingValue, observed: date(observedAt), restored: maybeDate(restoredAt) } : undefined,
});
