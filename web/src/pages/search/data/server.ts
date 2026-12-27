import { pageChange } from "../parts/PageChange";
import { siteChange } from "../parts/SiteChange";
import type { Timestamp } from "@bufbuild/protobuf/wkt";
import { durationMs, timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { DayState as ApiDayState, Device_SearchGap_Lacks, DeviceService, type Device as ApiDevice, type Device_Fact, type Device_Facts, type Device_Reading, type Device_Reason, type Report as ApiReport, type TimelineEntry as ApiEntry, type TimelineEntry_AddressContested as ApiContested, type VirtualGateway as ApiGateway } from "../../../gen/panoptes/api/v1/device_pb";
import { OccupancyService } from "../../../gen/panoptes/api/v1/occupancy_pb";
import { SavedSearchService, type SavedSearch as ApiSaved } from "../../../gen/panoptes/api/v1/saved_search_pb";
import { CameraPictureOutcome, VncOutcome, ScanOutcome, ScanRefusal, ScanService, ScanState as ApiScanState, Withheld_Reason, type DeviceScan } from "../../../gen/panoptes/api/v1/scan_pb";
import {
  FoundWord_Place,
  Reading_Kind,
  SearchService,
  Status as ApiStatus,
  Subject as ApiSubject,
  type CountResponse,
  type Filter as ApiFilter,
  type Hit as ApiHit,
  type HitFact,
  type Issue as ApiIssue,
  type Named as ApiNamed,
  type OpenPort as ApiPort,
  type ParsedQuery as ApiQuery,
  type QueryObject as ApiObject,
  type ReportPart as ApiPart,
  type SearchResponse,
  type Service as ApiService,
  type TextRange as ApiRange,
  type WebSite as ApiSite,
} from "../../../gen/panoptes/api/v1/search_pb";
import { TagRuleService } from "../../../gen/panoptes/api/v1/tag_rule_pb";
import { behind, connected, location, move, ownWifi, switchOnPort, switchPorts, waiting } from "./networkServer";
import type { DayState } from "./occupancy";
import { occupied } from "./occupancyServer";
import { notWatched, unwatched } from "./watching";
import type { Contest, VirtualGateway } from "../parts/contest";
import { addressServer } from "./addressServer";
import { manyServer, together } from "./manyServer";
import { sameDeviceServer } from "./sameServer";
import { speaker } from "./speakers";
import type * as t from "./types";
import { severityOf, vulnerabilityServer } from "./vulnerabilityServer";

/** Asks the server. This is the only place that knows the messages it speaks in. */
export function serverApi(transport: Transport): t.SearchApi {
  const search = createClient(SearchService, transport);
  const devices = createClient(DeviceService, transport);
  const occupancy = createClient(OccupancyService, transport);
  const saved = createClient(SavedSearchService, transport);
  const scans = createClient(ScanService, transport);
  const tagRules = createClient(TagRuleService, transport);
  return {
    async declineTag(tagRuleId, deviceId, excepted) {
      await tagRules.setTagRuleException({ tagRuleId, deviceId, excepted });
    },
    ...vulnerabilityServer(transport),
    ...sameDeviceServer(transport),
    ...addressServer(transport),
    ...manyServer(transport),
    filters: async (signal) => (await search.listFilters({}, { signal })).filters.map(filter),
    parse: async (query, signal) => parsed((await search.parse({ query }, { signal })).query),
    count: async (request, signal) => count(await search.count(request, { signal })),
    async search(request, signal) {
      const found = await search.search(request, { signal });
      return {
        ...count(found),
        hits: found.hits.map(hit),
        lastPage: Math.max(1, found.lastPage),
        onlyHolder: found.onlyHolderDeviceId || undefined,
        namedBy: found.namedByDeviceId || undefined,
        exportLimit: found.exportLimit,
        namesFirst: found.namesFirst,
      };
    },
    device: async (id, signal) => device((await devices.getDevice({ deviceId: id }, { signal })).device),
    document: async (id, signal) =>
      JSON.parse((await devices.getDocument({ deviceId: id }, { signal })).json) as t.Json,
    async timeline(id, cursor, signal) {
      const page = await devices.listTimeline({ deviceId: id, cursor }, { signal });
      return { entries: page.entries.flatMap(entry), next: page.nextCursor || undefined };
    },
    async previewDeletion(deviceId, signal) {
      const { device, firstSeenAt, lastSeenAt, ownershipRevision, ownedAddresses, partIds, parts, inUse, inSettings, hereLately, returns, addresses, services, screenshots, events, alerts, mentions } = await devices.previewDeletion({ deviceId }, { signal });
      return {
        name: device?.name ?? "", firstSeen: date(firstSeenAt), lastSeen: date(lastSeenAt), ownershipRevision, ownedAddresses, parts: partIds, partNames: parts.map((p) => p.name || p.id), inUse, inSettings, hereLately, returns,
        addresses: Number(addresses), services: Number(services), screenshots: Number(screenshots), events: Number(events), alerts: Number(alerts), mentions: Number(mentions),
      };
    },
    async deleteDevice(deviceId, partIds, ownershipRevision) {
      const { staysDeleted, journalFailed } = await devices.deleteDevice({ deviceId, partIds, ownershipRevision });
      return { staysDeleted, journalFailed };
    },
    async hidden(request, signal) {
      const { devices: hidden, total, lastPage, visitors } = await devices.listHiddenDevices(request, { signal });
      return {
        devices: hidden.map(({ device, mac, vendor, randomized, lastIp, addressSpace, lastSeenAt, hiddenAt }) => ({
          ...named(device), mac: mac || undefined, vendor: vendor || undefined, randomized, ip: lastIp || undefined, space: maybeNamed(addressSpace), lastSeen: date(lastSeenAt), hidden: date(hiddenAt),
        })),
        visitors: Number(visitors),
        total: Number(total),
        lastPage: Math.max(1, lastPage),
      };
    },
    async occupancy(signal) {
      const { ranges, moreRanges, offlineEyes, unwatched: missed } = await occupancy.listOccupancy({}, { signal });
      return { ranges: ranges.map(occupied), more: moreRanges, unwatched: missed.map(unwatched), offline: offlineEyes.map(({ eye, site, lastHeardAt }) => ({ eye: named(eye), site: named(site), since: date(lastHeardAt) })) };
    },
    async days(deviceId, signal) {
      const { from, days } = await devices.getDeviceDays({ deviceId }, { signal });
      return { from, days: days.map((day) => dayStates[day] ?? "unknown") };
    },
    waiting: async (filter, signal) => waiting(await devices.listWaitingAddresses(filter, { signal })),
    connected: async (deviceId, signal) => connected(await devices.listConnected({ deviceId }, { signal })),
    switchPorts: async (deviceId, signal) => switchPorts(await devices.getSwitch({ deviceId }, { signal })),
    async report({ query, filters, size }, signal) {
      const { query: read, devices, parts } = await search.report({ query, filters, size }, { signal });
      return { parsed: parsed(read), devices: Number(devices), breakdown: parts && breakdown(parts) };
    },
    exportUrl: ({ query, format, per }) => `/api/v1/export?${new URLSearchParams({ q: query, format, per })}`,
    saved: async (signal) => (await saved.listSavedSearches({}, { signal })).searches.map(savedSearch),
    save: async (settings) => savedSearch((await saved.createSavedSearch({ settings })).search),
    updateSaved: async (savedSearchId, settings, revision) => savedSearch((await saved.updateSavedSearch({ savedSearchId, settings, revision })).search),
    async deleteSaved(savedSearchId) {
      await saved.deleteSavedSearch({ savedSearchId });
    },
    async systems(signal) {
      return (await devices.listSystems({}, { signal })).systems.map(({ key, name }) => ({ key, name }));
    },
    async update(id, { tags, addTags: add, removeTags: remove, ...changes }) {
      const updated = await devices.updateDevice({ deviceId: id, ...changes, tags: tags && { tags }, changeTags: (add || remove) && { add, remove } });
      return device(updated.device);
    },
    async scans(deviceId, signal) {
      const { settings, scans: all, answeredInPlace, mayAnswerFor, ownPorts, busyPorts, vnc, cameras, settingsRevision } = await scans.getDeviceScans({ deviceId }, { signal });
      const { off = false, everyHours = 0, allPorts = false } = settings ?? {};
      return {
        settings: { off, everyHours, allPorts },
        revision: settingsRevision || undefined,
        scans: all.map(scan),
        inPlace: answeredInPlace.map(({ ip, transport, port, protocol, since, lastAt, listed }) => ({ ip, transport: transportOf(transport), port, protocol, since: date(since), last: date(lastAt), listed })),
        forNetworks: mayAnswerFor.map(({ network, transport, port, protocol, addresses }) => ({ network, transport: transportOf(transport), port, protocol, addresses })),
        ownPorts: ownPorts.map(({ transport, port, by, at }) => ({ transport: transportOf(transport), port, by: named(by), at: date(at) })),
        busy: busyPorts.map(({ ip, port, since, lastAt }) => ({ ip, port, since: date(since), last: date(lastAt) })),
        vnc: vnc && {
          unavailable: vnc.unavailable,
          allowed: vnc.allowed,
          by: vnc.by && named(vnc.by),
          at: vnc.at && date(vnc.at),
          ports: vnc.ports,
          looks: vnc.looks.map(({ addressSpace, port, outcome, reason, width, height, at, gone }) => ({ space: named(addressSpace), port, outcome: vncOutcomes[outcome], reason, width, height, at: date(at), gone })),
        },
        cameras: cameras && {
          unavailable: cameras.unavailable,
          allowed: cameras.allowed,
          by: cameras.by && named(cameras.by),
          at: cameras.at && date(cameras.at),
          ports: cameras.ports,
          looks: cameras.looks.map(({ addressSpace, port, outcome, codec, at }) => ({ space: named(addressSpace), port, outcome: cameraOutcomes[outcome], codec, at: date(at) })),
        },
      };
    },
    async scanNow(deviceId) {
      await scans.scanNow({ deviceId });
    },
    async allowAllPorts(deviceId) {
      await scans.allowAllPorts({ deviceId });
    },
    async scanAllPorts(deviceId) {
      await scans.scanAllPorts({ deviceId });
    },
    async cancelScan(deviceId) {
      await scans.cancelScan({ deviceId });
    },
    async updateScans(deviceId, settings, revision) {
      await scans.updateScanSettings({ deviceId, settings, revision });
    },
    async setOwnPort(deviceId, transport, port, own) {
      await scans.setOwnPort({ deviceId, transport, port, own });
    },
    async allowVnc(deviceId, allowed) {
      await scans.allowVncPictures({ deviceId, allowed });
    },
    async allowCamera(deviceId, allowed, retryOnly = false) {
      await scans.allowCameraPictures({ deviceId, allowed, retryOnly });
    },
  };
}

const scanStates: Partial<Record<number, t.ScanState>> = {
  [ApiScanState.UNSPECIFIED]: "planned",
  [ApiScanState.PLANNED]: "planned",
  [ApiScanState.UNDERWAY]: "underway",
  [ApiScanState.OFF]: "off",
  [ApiScanState.NO_ADDRESS]: "no_address",
  [ApiScanState.EXCLUDED]: "excluded",
  [ApiScanState.NO_WORKER]: "no_worker",
  [ApiScanState.NO_WORKER_AT_SITE]: "no_worker_at_site",
  [ApiScanState.UNSETTLED]: "unsettled",
  [ApiScanState.NOT_OURS]: "not_ours",
  [ApiScanState.TOO_FAR]: "too_far",
  [ApiScanState.RANGE_OFF]: "range_off",
  [ApiScanState.VISITING]: "visiting",
};

const outcomes: Partial<Record<ScanOutcome, t.LastScan["outcome"]>> = {
  [ScanOutcome.CUT_SHORT]: "cut_short",
  [ScanOutcome.REFUSED]: "refused",
  [ScanOutcome.CANCELLED]: "cancelled",
};

const refusals: Partial<Record<ScanRefusal, t.LeftAlone["why"]>> = {
  [ScanRefusal.EXCLUDED]: "excluded",
  [ScanRefusal.FORBIDDEN]: "forbidden",
  [ScanRefusal.UNREACHABLE]: "unreachable",
  [ScanRefusal.TOO_FAR]: "too_far",
  [ScanRefusal.GUARDED]: "guarded",
};

const cameraOutcomes: Record<CameraPictureOutcome, t.CameraLook["outcome"]> = {
  [CameraPictureOutcome.UNSPECIFIED]: "failed",
  [CameraPictureOutcome.SEEN]: "seen",
  [CameraPictureOutcome.LOGIN]: "login",
  [CameraPictureOutcome.NO_STREAM]: "no_stream",
  [CameraPictureOutcome.NO_DECODER]: "no_decoder",
  [CameraPictureOutcome.UNKNOWN_FORMAT]: "unknown_format",
  [CameraPictureOutcome.FAILED]: "failed",
};

const vncOutcomes: Record<VncOutcome, t.VncLook["outcome"]> = {
  [VncOutcome.UNSPECIFIED]: "failed",
  [VncOutcome.SEEN]: "seen",
  [VncOutcome.PASSWORD]: "password",
  [VncOutcome.TURNED_AWAY]: "turned_away",
  [VncOutcome.FAILED]: "failed",
};

const transportOf = (name: string): t.Transport => (name === "udp" ? "udp" : "tcp");

const withholding: Partial<Record<Withheld_Reason, NonNullable<t.Scan["notAsked"]>["why"]>> = {
  [Withheld_Reason.MACHINE]: "machine",
  [Withheld_Reason.UNCLASSIFIED]: "unclassified",
  [Withheld_Reason.ADDRESS]: "address",
  [Withheld_Reason.PORTS]: "ports",
};

const scan = ({ addressSpace, state, dueAt, again, cancelled, lastFinishedAt, lastOutcome, lastWorker, lastRefused, lastSilent, lastCancelled, stoppedAnswering, withheld, blocks, waitsFor, waitsSince, waitsForGuard, elsewhere, nobodyAt }: DeviceScan): t.Scan => ({
  nobodyAt: maybeNamed(nobodyAt),
  waitsFor: waitsFor && { worker: maybeNamed(waitsFor), heard: waitsSince && date(waitsSince), guard: waitsForGuard || undefined },
  elsewhere: elsewhere.length > 0 ? elsewhere.map(({ ip, site }) => ({ ip, site: maybeNamed(site) })) : undefined,
  notAsked: withheld && { why: withholding[withheld.reason] ?? "other", ip: withheld.ip },
  space: named(addressSpace),
  state: scanStates[state] ?? "planned",
  due: maybeDate(dueAt),
  again,
  cancelled,
  last: lastFinishedAt && { finished: date(lastFinishedAt), outcome: outcomes[lastOutcome] ?? "complete", worker: maybeNamed(lastWorker), left: lastRefused.map(({ ip, reason }) => ({ ip, why: refusals[reason] ?? "other" })), silent: lastSilent, cancelled: lastCancelled, stopped: stoppedAnswering },
  ...(blocks
    ? {
        blocks: {
          enabled: blocks.enabled,
          triedPorts: blocks.triedPorts,
          totalPorts: blocks.totalPorts,
          complete: blocks.complete,
          unchecked: blocks.unchecked,
          lastRoundEnded: maybeDate(blocks.lastRoundEndedAt),
          estimatedDone: maybeDate(blocks.estimatedDoneAt),
          targetIp: blocks.targetIp,
          whyNot: blocks.whyNot,
          blocker: maybeNamed(blocks.blocker),
          mayAllow: blocks.mayAllow,
          manualRunning: blocks.manualRunning,
          udpAsked: blocks.udpAsked,
        },
      }
    : {}),
});

/** One that isn't here is from a server that's newer than this app. */
const statuses: Partial<Record<ApiStatus, t.Status>> = {
  [ApiStatus.UNSPECIFIED]: "active",
  [ApiStatus.ACTIVE]: "active",
  [ApiStatus.STALE]: "stale",
  [ApiStatus.PROVISIONAL]: "provisional",
  [ApiStatus.RETIRED]: "retired",
};

/** One that isn't here is from a server that's newer than this app. */
const subjects: Partial<Record<ApiSubject, t.Subject>> = {
  [ApiSubject.UNSPECIFIED]: "device",
  [ApiSubject.DEVICE]: "device",
  [ApiSubject.BINDING]: "binding",
  [ApiSubject.SERVICE]: "service",
  [ApiSubject.LOCATION]: "location",
  [ApiSubject.VULNERABILITY]: "vulnerability",
};

const date = (at?: Timestamp): Date => (at ? timestampDate(at) : new Date(0));
const maybeDate = (at?: Timestamp): Date | undefined => at && timestampDate(at);
const named = (from?: ApiNamed): t.Named => ({ id: from?.id ?? "", name: from?.name ?? "" });
const maybeNamed = (from?: ApiNamed): t.Named | undefined => from && named(from);
const range = ({ start, end }: ApiRange) => ({ start, end });
const value = ({ filter, value }: { filter: string; value: string }) => ({ filter, value });

function filter(from: ApiFilter): t.Filter {
  const { name, aliases, doc, example, values, comparable, facet } = from;
  return { name, aliases, doc, example, values, comparable, facet, subject: subjects[from.subject] ?? "device", type: from.type as t.FilterType };
}

function issue({ code, message, hint, range }: ApiIssue): t.Issue {
  return { code, message, hint: hint || undefined, start: range?.start ?? 0, end: range?.end ?? 0 };
}

function parsed(from?: ApiQuery): t.ParsedQuery {
  const term = ({ text, filter, implied, called }: t.Term): t.Term => ({ text, filter, implied, called });
  const object = ({ subject: about, terms, present, absent }: ApiObject): t.QueryObject => {
    const subject = subjects[about] ?? "device";
    return {
      subject: subject === "device" ? "service" : subject,
      terms: terms.map(term),
      present: present.map(object),
      absent: absent.map(object),
    };
  };
  return {
    normalized: from?.normalized ?? "",
    toNarrow: from?.toNarrow || undefined,
    alternatives: (from?.alternatives ?? []).map((way) => ({
      device: way.device.map(term),
      present: way.present.map(object),
      absent: way.absent.map(object),
    })),
    errors: (from?.errors ?? []).map(issue),
    warnings: (from?.warnings ?? []).map(issue),
  };
}

function savedSearch(from?: ApiSaved): t.SavedSearch {
  if (!from) throw new Error("the server's answer has no saved search in it");
  const { name = "", description = "", query = "", shared = false, tile = false } = from.settings ?? {};
  return {
    id: from.savedSearchId,
    revision: from.revision || undefined,
    settings: { name, description, query, shared, tile },
    normalized: from.normalized,
    owner: maybeNamed(from.owner),
    editable: from.editable,
    alertRules: from.alertRules,
    problem: from.problem || undefined,
  };
}

const breakdown = ({ filter, rows, more }: ApiPart): t.Breakdown => ({
  filter,
  rows: rows.map(({ value, until, devices, query, parts }) => ({ value, until, devices: Number(devices), query, parts: parts && breakdown(parts) })),
  more,
});

function count(from: CountResponse | SearchResponse): t.Count {
  return {
    parsed: parsed(from.query),
    devices: Number(from.devices),
    facets: from.facets.map(({ filter, buckets }) => ({
      filter,
      buckets: buckets.map((b) => ({ value: b.value, devices: Number(b.devices), logo: logo(b.logo) })),
    })),
  };
}

const dayStates: Partial<Record<ApiDayState, DayState>> = { [ApiDayState.SEEN]: "seen", [ApiDayState.NOT_SEEN]: "not_seen", [ApiDayState.UNKNOWN]: "unknown" };

const logo = (name?: string) => (name ? `/api/v1/logos/${encodeURIComponent(name)}` : undefined);

const short = ({ value, several, probably }: HitFact | Device_Fact) => ({ value, several, probably });

const foundIn: Partial<Record<FoundWord_Place, t.FoundWord["place"]>> = { [FoundWord_Place.NAME]: "name", [FoundWord_Place.NOTE]: "note", [FoundWord_Place.MAC]: "mac", [FoundWord_Place.MAKER]: "maker", [FoundWord_Place.MODEL]: "model", [FoundWord_Place.PORT]: "port" };

function hit(from: ApiHit): t.Hit {
  const { vendors, probableVendors, randomized, hasVuln, worstVulnerability: worst, macs, tags, ruleTags, addressCount, serviceCount } = from;
  return {
    id: from.deviceId,
    readingSummary: from.readingSummary?.length ? from.readingSummary : undefined,
    name: from.name || undefined,
    status: statuses[from.status] ?? "active",
    site: maybeNamed(from.site),
    vendors,
    probableVendors,
    randomized: randomized && probableVendors.length === 0,
    type: from.type || undefined,
    facts: { maker: from.maker && short(from.maker), model: from.model && short(from.model), system: from.system && { ...short(from.system), key: from.system.key, version: from.system.version, product: from.system.product }, virtual: from.virtual && { ...short(from.virtual), key: from.virtual.key, onProbably: from.virtual.valueProbably }, reverseProxy: from.reverseProxy && { ...short(from.reverseProxy), key: from.reverseProxy.key }, logo: logo(from.logo) },
    hasVuln,
    worstVulnerability: worst && { id: worst.cveId, severity: severityOf(worst.severity), exploited: worst.exploited },
    asked: from.askedVulnerabilities.map(({ cveId, exploited, likely, possible, places }) => ({
      id: cveId,
      exploited,
      likely,
      possible,
      places: places.filter((p) => !p.suppressed).map(({ port, product, version, likely }) => ({ port, product, version, likely })),
    })),
    macs,
    tags,
    ruleTags,
    person: from.person || undefined,
    personFullName: from.personFullName || undefined,
    ownership: from.ownership === "company" || from.ownership === "personal" || from.ownership === "unknown" ? from.ownership : undefined,
    use: from.use || undefined,
    firstSeen: date(from.firstSeenAt),
    lastSeen: date(from.lastSeenAt),
    notWatched: notWatched(from.notWatched),
    remembered: maybeDate(from.rememberedSince),
    isNew: from.isNew,
    notOurs: from.notOurs,
    addresses: from.addresses.map(({ ip, addressSpace, lastKnown, contested, matched }) => ({
      ip,
      space: named(addressSpace),
      lastKnown,
      contested,
      matched,
    })),
    addressCount,
    locations: from.locations.map((l) => ({ switch: named(l.switch), port: l.port, vlan: l.vlan, matched: l.matched, behind: behind(l.behind), somewhereBehind: l.somewhereBehind })),
    services: from.services.flatMap((s) =>
      s.service ? [{ service: service(s.service), matched: s.matched, marks: s.marks.map(range) }] : [],
    ),
    serviceCount,
    // The announced ones are among the services, with what they're called.
    open: from.openPorts.filter((p) => !p.heard).map(openPort),
    moreOpen: from.moreOpenPorts,
    found: from.foundWords.flatMap(({ place, text, mark }) => {
      const known = foundIn[place];
      return known ? [{ place: known, text, mark: mark && range(mark) }] : [];
    }),
  };
}

function openPort({ port, transport, matched, exploited, noLogin, certificateExpired }: ApiPort): t.OpenPort {
  return { port, transport, matched, wrong: exploited ? "exploited" : noLogin ? "login" : certificateExpired ? "certificate" : undefined };
}

function service(from: ApiService): t.Service {
  const { key, port, transport, protocol, source, data } = from;
  const all = (filter: string) => from.fields.filter((f) => f.filter === filter).map((f) => f.value);
  const [product, version, status, title, issuer, expired] = [
    "product",
    "version",
    "http.status",
    "http.title",
    "ssl.cert.issuer.cn",
    "ssl.cert.expired",
  ].map((filter) => all(filter)[0]);
  const names = all("ssl.cert.subject.cn"); // the common name first
  const { certificate, screenshot } = from;
  return {
    key,
    port,
    transport,
    protocol,
    source,
    data,
    product,
    version,
    page: status === undefined ? undefined : { status: Number(status), title, location: from.httpLocation || undefined },
    certificate: certificate && {
      names,
      issuer: issuer ?? "",
      selfSigned: certificate.selfSigned,
      expired: expired === "true",
      issued: maybeDate(certificate.issuedAt),
      expires: maybeDate(certificate.expiresAt),
    },
    screenshot: screenshot && {
      url: `/api/v1/screenshots/${encodeURIComponent(screenshot.id)}`,
      taken: date(screenshot.takenAt),
      text: screenshot.ocrText,
    },
    noLogin: from.access === "open",
    passedOn: from.passedOn || undefined,
    askedAs: from.askedAs || undefined,
    otherSites: from.otherSites || undefined,
    sites: from.sites.length > 0 ? from.sites.map(site) : undefined,
    otherTlsUntried: from.otherTlsVersionsUntried || undefined,
    sameKey: from.sshKeyOthers || undefined,
    readings: readings(from),
    ip: from.ip || undefined,
    fields: from.fields.map(value),
    firstSeen: date(from.firstSeenAt),
    lastSeen: date(from.lastSeenAt),
    logo: logo(from.logo),
    technologies: from.technologies.length > 0 ? from.technologies.map((t) => ({ name: t.name, version: t.version || undefined, kind: t.kind || undefined, logo: logo(t.logo) })) : undefined,
  };
}

const site = (from: ApiSite): t.WebSite => ({
  name: from.name,
  secure: from.secure,
  status: from.status,
  title: from.title || undefined,
  leadsTo: from.leadsTo || undefined,
  certificateExpires: maybeDate(from.certificateExpiresAt),
  certificateForAnother: from.certificateForAnother,
  noSite: from.noSite || undefined,
  alsoAt: from.alsoAt.map(({ ip, device }) => ({ ip, device: device && named(device) })),
});

const readingKinds: Partial<Record<Reading_Kind, t.Reading["kind"]>> = {
  [Reading_Kind.SUPPLY_LEFT]: "supply left",
  [Reading_Kind.WASTE_FULL]: "waste full",
  [Reading_Kind.PAGES_PRINTED]: "pages printed",
};

/** What the device doesn't know is left out: it isn't 0. */
function readings({ readings, readingsAt }: ApiService): t.Service["readings"] {
  const list = readings.flatMap(({ kind: of, name, value, someLeft }) => {
    const kind = readingKinds[of];
    return kind && (value !== undefined || someLeft) ? [{ kind, name, value: value === undefined ? undefined : Number(value) }] : [];
  });
  return list.length > 0 && readingsAt ? { read: date(readingsAt), list } : undefined;
}

function report(from: ApiReport): t.Report {
  return {
    method: from.method,
    eye: named(from.reporter),
    firstSeen: date(from.firstSeenAt),
    lastSeen: date(from.lastSeenAt),
  };
}

const searchGaps: Partial<Record<Device_SearchGap_Lacks, t.SearchGap>> = {
  [Device_SearchGap_Lacks.SOME]: "some",
  [Device_SearchGap_Lacks.DETAILS]: "details",
  [Device_SearchGap_Lacks.ALL]: "all",
};

const reason = ({ rule, type, because, overruled, why }: Device_Reason) => ({ rule, type, because, overruled, why });
const fact = (from: Device_Fact): t.Fact => ({ ...short(from), readAt: maybeDate(from.readAt), from: from.source === "user" ? "person" : from.source === "port" ? "ports" : from.source === "directory" ? "directory" : from.source ? "itself" : "address", reasons: from.reasons.map(reason) });
const system = (from: Device_Fact): t.System => {
  const { key, version, builtOn, builtOnVersion, product } = from;
  const support = from.supportEnd ? { end: from.supportEnd, ended: from.supportEnded, regularEnded: from.regularEnded, allEditions: from.allEditions, paidUntil: from.paidUntil || undefined, probable: from.supportProbable } : undefined;
  return { ...fact(from), key, version, builtOn, builtOnVersion, product, support };
};

function facts({ maker, model, firmware, serialNumber: serial, assetId: asset, system: runs, virtual, reverseProxy, logo: name }: Partial<Device_Facts>): t.Facts {
  return { maker: maker && fact(maker), model: model && fact(model), firmware: firmware && fact(firmware), serial: serial && fact(serial), asset: asset && fact(asset), system: runs && system(runs), virtual: virtual && { ...fact(virtual), key: virtual.key, onProbably: virtual.valueProbably }, reverseProxy: reverseProxy && { ...fact(reverseProxy), key: reverseProxy.key }, logo: logo(name) };
}

/** What was read from a single device over SNMP. */
export const reading = (r: Device_Reading): t.DeviceReading => ({
  kind: r.kind, object: r.mibObject, sequence: r.sequence, onBattery: r.onBattery, percent: r.percent,
  label: r.label, value: r.value, at: date(r.observedAt), stale: r.stale, other: r.otherDisk, diskToken: r.diskToken || undefined, hidden: r.hidden, measure: r.measure,
});

function device(from?: ApiDevice): t.Device {
  if (!from) throw new Error("the server's answer has no device in it");
  const { name = "", tags = [], notes = "", known = false, type = "", maker = "", model = "", system: runs = "", virtual = "", reverseProxy = "", revision } = from.edits ?? {};
  const { type: counts = "", workedOut = "", confidence = 0, reasons = [] } = from.kind ?? {};
  return {
    id: from.deviceId,
    readings: from.readings.map(reading),
    name: from.name || undefined,
    status: statuses[from.status] ?? "active",
    site: maybeNamed(from.site),
    firstSeen: date(from.firstSeenAt),
    lastSeen: date(from.lastSeenAt),
    hidden: maybeDate(from.hiddenAt),
    goes: maybeDate(from.goesAt),
    deletable: from.deletable,
    isNew: from.isNew,
    edits: { name, tags, notes, known, type, maker, model, system: runs, virtual, reverseProxy, revision: revision || undefined },
    ruleTags: from.ruleTags,
    automaticTags: from.automaticTags.map(({ tag, tagRuleId, query, since, declined, missed }) => ({ tag, ruleId: tagRuleId, query, since: date(since), declined, missed: missed ? durationMs(missed) : 0 })),
    unwatchedBy: from.unwatchedBy.map(named),
    notWatched: notWatched(from.notWatched),
    disputes: from.disputes.map(({ ip, addressSpace, hasIt, other, gatewayHasIt, eye, otherEye, since }) => ({ ip, space: named(addressSpace), hasIt, other: other && named(other), gateway: gatewayHasIt, eye: named(eye), otherEye: named(otherEye), since: date(since) })),
    speaksForOthers: from.speaksForOthers.map(speaker),
    searchGap: from.searchGap && searchGaps[from.searchGap.lacks],
    kind: {
      type: counts,
      workedOut,
      confidence,
      reasons: reasons.map(reason),
    },
    facts: facts(from.facts ?? {}),
    macs: from.macs.map(({ mac, vendor, partBy, probableMaker: maker, randomized, reports }) => ({
      mac,
      vendor: vendor || undefined,
      partBy: partBy || undefined,
      probably: maker && { name: maker.name, sign: maker.sign, said: maker.said },
      randomized: randomized && !maker,
      reports: reports.map(report),
    })),
    bindings: from.bindings.map(({ ip, addressSpace, from, to, contested, reports }) => ({
      ip,
      space: named(addressSpace),
      from: date(from),
      to: maybeDate(to),
      contested,
      reports: reports.map(report),
    })),
    hostnames: from.hostnames.map(({ name, primary, reports }) => ({ name, primary, reports: reports.map(report) })),
    dhcp: from.dhcp.map(value),
    services: from.services.map(service),
    locations: from.locations.map(location),
    polled: from.polled,
    accessPoint: from.accessPoint,
    wifiNames: from.wifiNames,
    moreWifiNames: from.moreWifiNames,
    ownWifi: ownWifi(from.ownWifi),
    visitorSince: maybeDate(from.visitorSince),
    joined: maybeDate(from.joinedAt),
    remembered: maybeDate(from.rememberedSince),
    notOurs: from.notOurs,
    shared: from.sharedAddresses.map(({ ip, addressSpace, other, hasIt }) => ({ ip, space: named(addressSpace), other: named(other), hasIt })),
  };
}

/** The entry, or nothing if this app is too old to know what it says. */
function entry({ at: when, what }: ApiEntry): t.TimelineEntry[] {
  const at = date(when);
  switch (what.case) {
    case "appeared":
      return [{ at, kind: "appeared", visitorSince: maybeDate(what.value.visitorSince) }];
    case "wentStale":
      return [{ at, kind: "went_stale", unwatchedBy: what.value.unwatchedBy.map(named) }];
    case "returned":
      return [{ at, kind: "returned", since: date(what.value.lastSeenAt) }];
    case "addressGained":
    case "addressLost":
      return [
        {
          at,
          kind: what.case === "addressGained" ? "address_gained" : "address_lost",
          ip: what.value.ip,
          space: named(what.value.addressSpace),
        },
      ];
    case "addressContested": {
      const { ip, addressSpace } = what.value;
      return [{ at, kind: "address_contested", ip, space: named(addressSpace), ...contest(what.value) }];
    }
    case "hostnameChanged":
      return [{ at, kind: "hostname_changed", from: what.value.from, to: what.value.to }];
    case "whoseChanged":
      return [{ at, kind: "whose", ownership: what.value.ownership, before: what.value.oldOwnership, account: what.value.account, accountBefore: what.value.oldAccount }];
    case "classified":
      return [{ at, kind: "classified", from: what.value.from, to: what.value.to }];
    case "serviceStarted":
    case "serviceEnded": {
      const { protocol, port, transport, label, silent } = what.value;
      const service = { protocol, port, transport, label: label || undefined };
      return [what.case === "serviceStarted" ? { at, kind: "service_started", ...service } : { at, kind: "service_ended", ...service, silent: silent || undefined }];
    }
    case "edited":
      return [{ at, kind: "edited", by: what.value.by || undefined, fields: what.value.fields, together: together(what.value.together) }];
    case "merged":
      return [{ at, kind: "merged", other: what.value.deviceId }];
    case "decided": {
      const { by, undone, itself, what: said } = what.value;
      const kinds = { merged: "merged", mergedInto: "merged_into", splitOff: "split_off", splitFrom: "split_from", keptApart: "kept_apart" } as const;
      return said.case ? [{ at, kind: "decided", what: kinds[said.case], other: named(said.value), by: by || undefined, undone, itself: itself || undefined }] : [];
    }
    case "portsFound":
      return [{ at, kind: "ports_found", ports: what.value.ports.map(({ port, protocol, label }) => ({ port, protocol, label })), total: what.value.total }];
    case "retired":
      return [{ at, kind: "retired" }];
    case "vulnerable":
    case "exploited":
    case "likelyExploited": {
      const kind = what.case === "likelyExploited" ? "likely_exploited" : what.case;
      const worst = what.value.vulnerabilities.map(({ cveId, severity, epss, software, passedOn }) => ({ id: cveId, severity: severity === "unknown" ? "" : severity, epss, software, passedOn: passedOn || undefined }));
      return [{ at, kind, worst, total: what.value.total }];
    }
    case "moved":
      return [{ at, kind: "moved", move: move(what.value) }];
    case "pageChanged":
      return [{ at, ...pageChange(what.value), before: what.value.beforeScreenshotId ? `/api/v1/screenshots/${encodeURIComponent(what.value.beforeScreenshotId)}` : undefined }];
    case "siteChanged":
      return [{ at, ...siteChange(what.value) }];
    case "vlanChanged":
      return [{ at, kind: "vlan_changed", move: move(what.value) }];
    case "newOnPort":
      return [{ at, kind: "new_on_port", move: move(what.value) }];
    case "switchOnPort":
      return [{ at, kind: "switch_on_port", ...switchOnPort(what.value) }];
    default:
      return [];
  }
}

/** Who uses an address besides the device that it's about. The event log has the same message. */
export const contest = ({ others, gateways, polled, alsoIps }: ApiContested): Contest => ({
  others: others.map(named),
  gateways: gateways.map(gateway),
  polled: polled && named(polled),
  also: alsoIps.length > 0 ? alsoIps : undefined,
});

export const gateway = ({ protocol, group, mac }: ApiGateway): VirtualGateway => ({ protocol, group, mac });
