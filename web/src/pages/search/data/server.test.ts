import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, createRouterTransport, type ServiceImpl } from "@connectrpc/connect";
import { expect, test } from "vitest";
import {
  type DayState,
  Device_SearchGap_Lacks,
  DeviceService,
  ListTimelineResponseSchema,
  UpdateDeviceRequestSchema,
  type GetDeviceResponseSchema,
  type UpdateDeviceRequest,
} from "../../../gen/panoptes/api/v1/device_pb";
import { Reading_Kind, SearchService, Status, Subject, type SearchRequest } from "../../../gen/panoptes/api/v1/search_pb";
import { CameraPictureOutcome, VncOutcome, ScanOutcome, ScanRefusal, ScanService, ScanState, Withheld_Reason } from "../../../gen/panoptes/api/v1/scan_pb";
import { serverApi } from "./server";

const day = (n: number) => new Date(Date.UTC(2026, 11, n));
const at = (n: number) => timestampFromDate(day(n));

function apiWith(search: Partial<ServiceImpl<typeof SearchService>>, device: Partial<ServiceImpl<typeof DeviceService>> = {}) {
  return serverApi(
    createRouterTransport(({ service }) => {
      service(SearchService, search);
      service(DeviceService, device);
    }),
  );
}

test("asks for a page of results, and reads all of what comes back", async () => {
  let asked: SearchRequest | undefined;
  const api = apiWith({
    search(request) {
      asked = request;
      return {
        query: {
          normalized: "ssh last_seen:<30d",
          alternatives: [
            {
              device: [{ text: "last_seen:<30d", filter: "last_seen", implied: true }],
              present: [
                { subject: Subject.SERVICE, terms: [{ text: "ssh" }], present: [{ subject: Subject.VULNERABILITY, terms: [{ text: "vuln.kev:true", filter: "vuln.kev" }] }] },
                { subject: Subject.LOCATION, terms: [{ text: "vlan:20", filter: "vlan" }] },
              ],
              absent: [{ subject: Subject.BINDING, terms: [{ text: "net:192.0.2.0/24", filter: "net" }] }],
            },
          ],
          warnings: [{ code: "wildcard", message: "m", range: { start: 1, end: 3 } }],
        },
        devices: 41n,
        facets: [{ filter: "port", buckets: [{ value: "22", devices: 40n }] }],
        hits: [
          {
            deviceId: "d1",
            status: Status.STALE,
            site: { id: "s1", name: "Office" },
            hasVuln: true,
            worstVulnerability: { cveId: "CVE-2999-10001", exploited: true, severity: "low" },
            askedVulnerabilities: [{ cveId: "CVE-2999-10004", severity: "high", exploited: false, likely: 1, possible: 2, suppressed: 1, places: [{ port: 22, transport: "tcp", product: "OpenSSH", version: "9.2p1", likely: true }, { port: 23, suppressed: true }] }],
            vendors: ["Acme"],
            randomized: true,
            probableVendors: ["Example"],
            firstSeenAt: at(1),
            lastSeenAt: at(2),
            addresses: [{ ip: "192.0.2.1", addressSpace: { id: "a1", name: "main" }, lastKnown: true }],
            addressCount: 9,
            ruleTags: ["database"],
            services: [
              {
                service: { key: "k", port: 22, transport: "tcp", protocol: "ssh", source: "passive", data: "ssh", screenshot: { id: "a/b", takenAt: at(2), ocrText: "Sign in" }, otherTlsVersionsUntried: true, readingsAt: at(2),
                  readings: [{ kind: 1, name: "Black toner", value: 0n }, { kind: 1, name: "Nobody knows" }, { kind: 1, name: "Drum", someLeft: true }, { kind: 3, value: 12408n }, { kind: 99 as Reading_Kind, value: 1n }] },
                matched: true,
                marks: [{ start: 0, end: 3 }],
              },
            ],
            serviceCount: 5,
          },
        ],
        lastPage: 3,
        onlyHolderDeviceId: "d1",
        namedByDeviceId: "d2",
      };
    },
  });
  const found = await api.search({ query: "ssh", page: 2, pageSize: 20, facets: [{ filter: "port", size: 6 }] });

  expect(asked).toMatchObject({ query: "ssh", page: 2, pageSize: 20, facets: [{ filter: "port", size: 6 }] });
  expect(found).toMatchObject({
    devices: 41,
    lastPage: 3,
    onlyHolder: "d1",
    namedBy: "d2",
    facets: [{ filter: "port", buckets: [{ value: "22", devices: 40 }] }],
    parsed: {
      normalized: "ssh last_seen:<30d",
      errors: [],
      warnings: [{ code: "wildcard", start: 1, end: 3 }],
      alternatives: [
        {
          device: [{ text: "last_seen:<30d", implied: true }],
          present: [
            { subject: "service", terms: [{ text: "ssh" }], present: [{ subject: "vulnerability", terms: [{ text: "vuln.kev:true" }] }], absent: [] },
            { subject: "location", terms: [{ text: "vlan:20" }] },
          ],
          absent: [{ subject: "binding" }],
        },
      ],
    },
  });
  expect(found.hits[0]).toMatchObject({
    id: "d1",
    name: undefined,
    status: "stale",
    site: { name: "Office" },
    hasVuln: true,
    worstVulnerability: { id: "CVE-2999-10001", exploited: true, severity: "low" },
    asked: [{ id: "CVE-2999-10004", exploited: false, likely: 1, possible: 2, places: [{ port: 22, product: "OpenSSH", version: "9.2p1", likely: true }] }],
    vendors: ["Acme"],
    probableVendors: ["Example"],
    randomized: false,
    firstSeen: day(1),
    lastSeen: day(2),
    addresses: [{ ip: "192.0.2.1", space: { name: "main" }, lastKnown: true, contested: false, matched: false }],
    addressCount: 9,
    ruleTags: ["database"],
    services: [{ service: { key: "k", port: 22, screenshot: { url: "/api/v1/screenshots/a%2Fb", taken: day(2), text: "Sign in" }, otherTlsUntried: true,
      readings: { read: day(2), list: [{ kind: "supply left", name: "Black toner", value: 0 }, { kind: "supply left", name: "Drum" }, { kind: "pages printed", name: "", value: 12408 }] } }, matched: true, marks: [{ start: 0, end: 3 }] }],
    serviceCount: 5,
  });
});

test("a query with mistakes comes back as an answer", async () => {
  const api = apiWith({
    count: () => ({ query: { errors: [{ code: "syntax", message: "m", hint: "h", range: { start: 0, end: 1 } }] } }),
  });
  expect(await api.count({ query: "(", facets: [] })).toEqual({
    parsed: { normalized: "", alternatives: [], warnings: [], errors: [{ code: "syntax", message: "m", hint: "h", start: 0, end: 1 }] },
    devices: 0,
    facets: [],
  });
});

test("reads a device, with what isn't known left out", async () => {
  const device: MessageInitShape<typeof GetDeviceResponseSchema>["device"] = {
    deviceId: "d1",
    status: Status.PROVISIONAL,
    firstSeenAt: at(1),
    lastSeenAt: at(2),
    ruleTags: ["self-signed"],
    bindings: [
      { ip: "192.0.2.1", from: at(1), reports: [{ method: "ip_sweep", reporter: { id: "e1", name: "eye-1" }, lastSeenAt: at(2) }] },
      { ip: "192.0.2.2", from: at(1), to: at(2) },
    ],
    macs: [
      { mac: "02:00:5e:00:53:01", randomized: true, probableMaker: { name: "Example", sign: "routes" } },
      { mac: "02:00:5e:00:53:02", randomized: true },
    ],
  };
  const api = apiWith({}, { getDevice: () => ({ device }) });
  expect(await api.device("d1")).toMatchObject({
    id: "d1",
    name: undefined,
    site: undefined,
    status: "provisional",
    edits: { name: "", tags: [], notes: "", known: false, type: "" },
    ruleTags: ["self-signed"],
    kind: { type: "", workedOut: "", confidence: 0, reasons: [] },
    bindings: [
      { ip: "192.0.2.1", to: undefined, reports: [{ method: "ip_sweep", eye: { name: "eye-1" }, lastSeen: day(2) }] },
      { ip: "192.0.2.2", to: day(2) },
    ],
    macs: [
      { vendor: undefined, probably: { name: "Example", sign: "routes", said: "" }, randomized: false },
      { vendor: undefined, probably: undefined, randomized: true },
    ],
  });
});

test("reads what can't be known for sure about a device", async () => {
  const [north, west] = [{ id: "n", name: "north" }, { id: "w", name: "west" }];
  const api = apiWith({}, {
    getDevice: () => ({
      device: {
        deviceId: "d1", firstSeenAt: at(1), lastSeenAt: at(2), unwatchedBy: [north], searchGap: { lacks: Device_SearchGap_Lacks.DETAILS },
        disputes: [{ ip: "192.0.2.9", addressSpace: { id: "a", name: "main" }, hasIt: true, other: { id: "p", name: "printer" }, eye: north, otherEye: west, since: at(1) }, { ip: "192.0.2.8" }],
        sharedAddresses: [{ ip: "192.0.2.7", addressSpace: { id: "a", name: "main" }, other: { id: "p", name: "printer" }, hasIt: true, since: at(1) }],
        speaksForOthers: [{ how: 1, device: { id: "d1", name: "router" }, mac: "00:00:5e:00:53:01", eye: north, range: "192.0.2.0/24", addresses: 40, lastAt: at(2) }, { how: 2, interface: "vlan20" }],
      },
    }),
  });
  const device = await api.device("d1");
  expect(device).toMatchObject({ unwatchedBy: [north], searchGap: "details" });
  expect(device.disputes[0]).toEqual({ ip: "192.0.2.9", space: { id: "a", name: "main" }, hasIt: true, other: { id: "p", name: "printer" }, gateway: false, eye: north, otherEye: west, since: day(1) });
  expect(device.disputes[1]).toMatchObject({ hasIt: false, other: undefined });
  expect(device.shared).toEqual([{ ip: "192.0.2.7", space: { id: "a", name: "main" }, other: { id: "p", name: "printer" }, hasIt: true }]);
  expect(device.speaksForOthers[0]).toEqual({ how: "answers", device: { id: "d1", name: "router" }, mac: "00:00:5e:00:53:01", eye: north, where: "192.0.2.0/24", addresses: 40, last: day(2) });
  expect(device.speaksForOthers[1]).toMatchObject({ how: "repeats", device: undefined, where: "vlan20" });
  const calm = apiWith({}, { getDevice: () => ({ device: { deviceId: "d1", firstSeenAt: at(1), lastSeenAt: at(2) } }) });
  expect(await calm.device("d1")).toMatchObject({ unwatchedBy: [], disputes: [], speaksForOthers: [], searchGap: undefined });
});

test("reads what kind of device it is, and why", async () => {
  const api = apiWith({}, {
    getDevice: () => ({
      device: {
        deviceId: "d1",
        edits: { type: "webcam" },
        kind: { type: "webcam", chosen: true, workedOut: "printer", confidence: 0.5, reasons: [{ rule: "airprint", type: "printer", because: ["x"], why: "w" }] },
      },
    }),
    updateDevice: ({ type }) => ({ device: { deviceId: "d1", edits: { type } } }),
  });
  expect(await api.device("d1")).toMatchObject({
    edits: { type: "webcam" },
    kind: { type: "webcam", workedOut: "printer", confidence: 0.5, reasons: [{ rule: "airprint", type: "printer", because: ["x"], overruled: false, why: "w" }] },
  });
  expect((await api.update("d1", { type: "router" })).edits.type).toBe("router");
  expect((await api.update("d1", { type: "" })).edits.type).toBe("");
});

test("reads which logos software and web technologies have, and what isn't known about them is left out", async () => {
  const technologies = [{ name: "jQuery", kind: "JavaScript libraries", logo: "jquery", version: "3.6.0" }, { name: "Something" }];
  const api = apiWith(
    { count: () => ({ facets: [{ filter: "product", buckets: [{ value: "OpenSSH", devices: 3n, logo: "openssh" }, { value: "Fern", devices: 1n }] }] }) },
    { getDevice: () => ({ device: { deviceId: "d1", services: [{ key: "a", port: 443, logo: "nginx", technologies }, { key: "b", port: 22 }] } }) },
  );
  expect((await api.count({ query: "", facets: [] })).facets).toEqual([{ filter: "product", buckets: [{ value: "OpenSSH", devices: 3, logo: "/api/v1/logos/openssh" }, { value: "Fern", devices: 1, logo: undefined }] }]);
  const [web, ssh] = (await api.device("d1")).services;
  expect([web!.logo, web!.technologies]).toEqual(["/api/v1/logos/nginx", [{ name: "jQuery", version: "3.6.0", kind: "JavaScript libraries", logo: "/api/v1/logos/jquery" }, { name: "Something", version: undefined, kind: undefined, logo: undefined }]]);
  expect([ssh!.logo, ssh!.technologies]).toEqual([undefined, undefined]);
});

test("reads what a device says itself, with what it doesn't say left out", async () => {
  const system = { value: "UniFi", key: "unifi", builtOn: "Linux", builtOnVersion: "3.9.8", product: true };
  const api = apiWith({}, { getDevice: () => ({ device: { deviceId: "d1", facts: { model: { several: ["A-1", "B-2"], readAt: at(2) }, serialNumber: { value: "X-77", source: "neighbor" }, assetId: { value: "A-1", source: "neighbor" }, system: { ...system, probably: true, source: "port", reasons: [{ rule: "r", type: "UniFi", because: ["x"], why: "w" }] }, logo: "unifi" } } }) });
  expect((await api.device("d1")).facts).toEqual({
    maker: undefined,
    model: { value: "", several: ["A-1", "B-2"], probably: false, readAt: day(2), from: "address", reasons: [] },
    firmware: undefined,
    serial: { value: "X-77", several: [], probably: false, readAt: undefined, from: "itself", reasons: [] },
    asset: { value: "A-1", several: [], probably: false, readAt: undefined, from: "itself", reasons: [] },
    logo: "/api/v1/logos/unifi",
    system: { ...system, several: [], probably: true, version: "", readAt: undefined, from: "ports", reasons: [{ rule: "r", type: "UniFi", because: ["x"], overruled: false, why: "w" }] },
  });
});

test("reads what a device is connected through, and that it isn't ours", async () => {
  const behind = { device: { id: "ap", name: "ap-hall" }, type: "WAP", tellsNobody: true };
  const api = apiWith(
    { search: () => ({ hits: [{ deviceId: "d1", firstSeenAt: at(1), lastSeenAt: at(2), notOurs: true, locations: [{ switch: { id: "s", name: "sw" }, port: "1", behind }, { port: "2" }] }] }) },
    { getDevice: () => ({ device: { deviceId: "d1", firstSeenAt: at(1), lastSeenAt: at(2), notOurs: true, locations: [{ port: { port: "1" }, behind: { ...behind, type: "", tellsNobody: false } }] } }) },
  );
  const [hit] = (await api.search({ query: "", page: 1, pageSize: 5, facets: [] })).hits;
  expect(hit).toMatchObject({ notOurs: true, locations: [{ port: "1", behind: { device: { id: "ap", name: "ap-hall" }, type: "WAP", silent: true } }, { port: "2", behind: undefined }] });
  expect(await api.device("d1")).toMatchObject({ notOurs: true, locations: [{ behind: { device: { id: "ap", name: "ap-hall" }, type: undefined, silent: false } }] });
});

test("sends only what was edited, and what it was made from", async () => {
  const sent: UpdateDeviceRequest[] = [];
  const api = apiWith({}, {
    updateDevice(request) {
      sent.push(request);
      return { device: { deviceId: "d1" } };
    },
  });
  await api.update("d1", { removeTags: ["old"], revision: "r" });
  await api.update("d1", { name: "" });
  expect(sent).toEqual([
    create(UpdateDeviceRequestSchema, { deviceId: "d1", changeTags: { remove: ["old"] }, revision: "r" }),
    create(UpdateDeviceRequestSchema, { deviceId: "d1", name: "" }),
  ]);
});

test("reads the timeline, and leaves out what it doesn't know", async () => {
  const cursors: string[] = [];
  const api = apiWith({}, {
    listTimeline({ cursor }) {
      cursors.push(cursor);
      return create(ListTimelineResponseSchema, {
        entries: [
          { at: at(3), what: { case: "hostnameChanged", value: { from: "a", to: "b" } } },
          { at: at(3), what: { case: "pageChanged", value: { beforeScreenshotId: "prior", ip: "192.0.2.1", port: 80, old: { title: "Home" }, new: { login: true } } } },
          { at: at(3), what: { case: "siteChanged", value: { ip: "192.0.2.1", port: 443, name: "wiki.example.com", title: "Wiki", gone: true } } },
          { at: at(2) },
          { at: at(2), what: { case: "exploited", value: { vulnerabilities: [{ cveId: "CVE-1", severity: "unknown", epss: 0.5, software: ["nginx 1.24.0"] }], total: 3 } } },
          { at: at(2), what: { case: "serviceEnded", value: { protocol: "http", port: 80, transport: "tcp", silent: true } } },
          { at: at(2), what: { case: "portsFound", value: { ports: [{ port: 41_235, protocol: "http", label: "Fern" }, { port: 50_022 }], total: 9 } } },
          { at: at(1), what: { case: "likelyExploited", value: {} } },
          { at: at(1), what: { case: "decided", value: { by: "sam", what: { case: "splitOff", value: { id: "d2", name: "den" } } } } },
          { at: at(1), what: { case: "decided", value: { undone: true } } },
          { at: at(1), what: { case: "appeared", value: {} } },
          { at: at(1), what: { case: "appeared", value: { visitorSince: at(2) } } },
        ],
        nextCursor: cursor ? "" : "more",
      });
    },
  });
  expect(await api.timeline("d1")).toEqual({
    entries: [
      { at: day(3), kind: "hostname_changed", from: "a", to: "b" },
      { at: day(3), kind: "page_changed", before: "/api/v1/screenshots/prior", ip: "192.0.2.1", port: 80, from: { title: "Home", app: "", login: false }, to: { title: "", app: "", login: true } },
      { at: day(3), kind: "site_changed", ip: "192.0.2.1", port: 443, name: "wiki.example.com", title: "Wiki", gone: true },
      { at: day(2), kind: "exploited", worst: [{ id: "CVE-1", severity: "", epss: 0.5, software: ["nginx 1.24.0"] }], total: 3 },
      { at: day(2), kind: "service_ended", protocol: "http", port: 80, transport: "tcp", silent: true },
      { at: day(2), kind: "ports_found", ports: [{ port: 41_235, protocol: "http", label: "Fern" }, { port: 50_022, protocol: "", label: "" }], total: 9 },
      { at: day(1), kind: "likely_exploited", worst: [], total: 0 },
      { at: day(1), kind: "decided", what: "split_off", other: { id: "d2", name: "den" }, by: "sam", undone: false },
      { at: day(1), kind: "appeared", visitorSince: undefined },
      { at: day(1), kind: "appeared", visitorSince: day(2) },
    ],
    next: "more",
  });
  expect((await api.timeline("d1", "more")).next).toBeUndefined();
  expect(cursors).toEqual(["", "more"]);
});

test("reads the days, and says that nobody knows for one that it doesn't understand", async () => {
  const api = apiWith({}, { getDeviceDays: ({ deviceId }) => ({ from: deviceId === "d1" ? "2026-09-24" : "", days: [1, 2, 3, 0, 99 as DayState] }) });
  expect(await api.days("d1")).toEqual({ from: "2026-09-24", days: ["seen", "not_seen", "unknown", "unknown", "unknown"] });
});

test("reads the document, and passes on a failure with its code", async () => {
  const api = apiWith({}, {
    getDocument: () => ({ json: '{"port":[22]}' }),
    getDevice() {
      throw new ConnectError("there's no such device", Code.NotFound);
    },
  });
  expect(await api.document("d1")).toEqual({ port: [22] });
  await expect(api.device("nope")).rejects.toMatchObject({ code: Code.NotFound });
});

test("reads what's known about a probed service, and which ports are open", async () => {
  const field = (filter: string, value: string) => ({ filter, value });
  const https = {
    key: "k1",
    port: 443,
    transport: "tcp",
    protocol: "http",
    source: "active",
    fields: [
      field("product", "nginx"),
      field("version", "1.24.0"),
      field("http.title", "Sign in"),
      field("http.status", "401"),
      field("ssl.cert.subject.cn", "nas.example.com"),
      field("ssl.cert.subject.cn", "nas"),
      field("ssl.cert.issuer.cn", "Example CA"),
      field("ssl.cert.expired", "true"),
    ],
    ip: "192.0.2.10",
    access: "open",
    httpLocation: "https://elsewhere.example.com/",
    certificate: { issuedAt: at(1), expiresAt: at(2), selfSigned: true },
  };
  const services = [
    { service: https },
    { service: { key: "k2", port: 53, transport: "udp", protocol: "dns", source: "active" } },
    { service: { key: "k3", port: 22, transport: "tcp", protocol: "ssh", source: "active", sshKeyOthers: 2 } },
    { service: { key: "k4", port: 5353, transport: "udp", protocol: "mdns", source: "passive" } },
  ];
  const openPorts = [
    { port: 53, transport: "tcp", matched: true },
    { port: 443, transport: "tcp", noLogin: true, certificateExpired: true },
    { port: 5353, transport: "udp", heard: true },
    { port: 8443, transport: "tcp", exploited: true, noLogin: true },
    { port: 9443, transport: "tcp", certificateExpired: true },
  ];
  const api = apiWith({ search: () => ({ hits: [{ deviceId: "d1", services, openPorts, moreOpenPorts: 7 }] }) });
  const [hit] = (await api.search({ query: "", facets: [], page: 1, pageSize: 20 })).hits;
  expect(hit!.services[0]!.service).toMatchObject({
    product: "nginx",
    version: "1.24.0",
    page: { status: 401, title: "Sign in", location: "https://elsewhere.example.com/" },
    certificate: { names: ["nas.example.com", "nas"], issuer: "Example CA", selfSigned: true, expired: true, issued: day(1), expires: day(2) },
    noLogin: true,
    ip: "192.0.2.10",
  });
  expect(hit!.services[1]!.service).toMatchObject({ product: undefined, page: undefined, certificate: undefined, noLogin: false, ip: undefined, sameKey: undefined });
  expect(hit!.services[2]!.service).toMatchObject({ sameKey: 2 });
  expect(hit!.open).toEqual([
    { port: 53, transport: "tcp", matched: true },
    { port: 443, transport: "tcp", matched: false, wrong: "login" },
    { port: 8443, transport: "tcp", matched: false, wrong: "exploited" },
    { port: 9443, transport: "tcp", matched: false, wrong: "certificate" },
  ]);
  expect(hit!.moreOpen).toBe(7);
});

test("reads a report down to its last filter, and saved searches", async () => {
  const api = apiWith({
    report: ({ filters, size }) => ({
      query: {},
      devices: 9n,
      parts: {
        filter: filters[0],
        more: size === 10,
        rows: [{ value: "Office", devices: 5n, query: "site:Office", parts: { filter: filters[1], rows: [{ value: "22", devices: 2n, query: "site:Office port:22" }] } }],
      },
    }),
  });
  expect(await api.report({ query: "", filters: ["site", "port"], size: 10 })).toMatchObject({
    devices: 9,
    breakdown: {
      filter: "site",
      more: true,
      rows: [
        {
          value: "Office",
          devices: 5,
          query: "site:Office",
          parts: { filter: "port", more: false, rows: [{ value: "22", devices: 2, query: "site:Office port:22", parts: undefined }] },
        },
      ],
    },
  });
  // A stretch of time can have no start or no end, which isn't the same as not knowing it.
  const times = apiWith({ report: () => ({ query: {}, devices: 3n, parts: { filter: "first_seen", rows: [{ value: "", until: "2026-01-01T00:00:00Z" }, { value: "2026-01-01T00:00:00Z", until: "" }] } }) });
  expect((await times.report({ query: "", filters: ["first_seen"], size: 10 })).breakdown!.rows.map(({ value, until }) => [value, until])).toEqual([["", "2026-01-01T00:00:00Z"], ["2026-01-01T00:00:00Z", ""]]);
  expect(api.exportUrl({ query: 'title:"a & b"', format: "csv", per: "service" })).toBe("/api/v1/export?q=title%3A%22a+%26+b%22&format=csv&per=service");
});

test("a report on a query with mistakes has nothing to show but those", async () => {
  const api = apiWith({ report: () => ({ query: { errors: [{ code: "syntax", message: "m" }] } }) });
  const { parsed, breakdown } = await api.report({ query: "(", filters: ["port"], size: 10 });
  expect(parsed.errors).toHaveLength(1);
  expect(breakdown).toBeUndefined();
});

test("scans of a device", async () => {
  const seen: unknown[] = [];
  const at = new Date("2026-03-01T12:00:00Z");
  const when = timestampFromDate(at);
  const space = { id: "a1", name: "main" };
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(ScanService, {
        getDeviceScans: ({ deviceId }) => ({
          settings: deviceId === "usual" ? undefined : { off: true, everyHours: 6, allPorts: true },
          scans: [
            { addressSpace: space, state: ScanState.PLANNED, dueAt: when },
            { addressSpace: space, state: ScanState.UNDERWAY, again: true, cancelled: true, lastFinishedAt: when, lastOutcome: ScanOutcome.CUT_SHORT, lastWorker: { id: "w1", name: "worker" }, lastSilent: true, stoppedAnswering: 2, lastRefused: [{ ip: "192.0.2.7", reason: ScanRefusal.FORBIDDEN }, { ip: "192.0.2.8", reason: 99 as ScanRefusal }] },
            { addressSpace: space, state: ScanState.UNSETTLED, withheld: { reason: Withheld_Reason.ADDRESS, ip: "192.0.2.9" } },
            { addressSpace: space, state: ScanState.NOT_OURS, withheld: { reason: 99 as Withheld_Reason } },
            { addressSpace: space, state: ScanState.TOO_FAR },
            { addressSpace: space, state: ScanState.NO_WORKER, lastFinishedAt: when, lastOutcome: ScanOutcome.CANCELLED, lastCancelled: true },
          ],
          answeredInPlace: [{ ip: "192.0.2.7", transport: "udp", port: 53, protocol: "dns", since: when, lastAt: when, listed: true }],
          busyPorts: [{ ip: "192.0.2.7", port: 502, since: when, lastAt: when }],
          mayAnswerFor: [{ network: "192.0.2.0/24", transport: "tcp", addresses: 3 }],
          ownPorts: [{ transport: "tcp", port: 53, by: { id: "u1", name: "alma" }, at: when }],
          cameras: { allowed: true, ports: [554], looks: [{ addressSpace: { id: "lan", name: "LAN" }, port: 554, outcome: CameraPictureOutcome.NO_DECODER, codec: "H.264", at: when }] },
          vnc: { allowed: true, by: { id: "u1", name: "alma" }, at: when, ports: [5900], looks: [{ addressSpace: { id: "lan", name: "LAN" }, port: 5900, outcome: VncOutcome.TURNED_AWAY, reason: "busy", at: when, gone: true }] },
        }),
        setOwnPort({ deviceId, transport, port, own }) {
          seen.push([deviceId, transport, port, own]);
          return {};
        },
        cancelScan({ deviceId }) {
          seen.push(["cancelled", deviceId]);
          return {};
        },
        allowCameraPictures({ deviceId, allowed }) {
          seen.push([deviceId, "camera", allowed]);
          return {};
        },
        allowVncPictures({ deviceId, allowed }) {
          seen.push([deviceId, "vnc", allowed]);
          return {};
        },
        scanNow({ deviceId }) {
          seen.push(deviceId);
          return {};
        },
        scanAllPorts({ deviceId }) {
          seen.push(["all", deviceId]);
          return {};
        },
        updateScanSettings({ deviceId, settings }) {
          seen.push([deviceId, settings?.off, settings?.everyHours, settings?.allPorts]);
          return {};
        },
      });
    }),
  );
  expect(await api.scans("d1")).toEqual({
    settings: { off: true, everyHours: 6, allPorts: true },
    scans: [
      { space, state: "planned", due: at, again: false, cancelled: false, last: undefined },
      { space, state: "underway", due: undefined, again: true, cancelled: true, last: { finished: at, outcome: "cut_short", worker: { id: "w1", name: "worker" }, left: [{ ip: "192.0.2.7", why: "forbidden" }, { ip: "192.0.2.8", why: "other" }], silent: true, cancelled: false, stopped: 2 } },
      { space, state: "unsettled", due: undefined, again: false, cancelled: false, last: undefined, notAsked: { why: "address", ip: "192.0.2.9" } },
      { space, state: "not_ours", due: undefined, again: false, cancelled: false, last: undefined, notAsked: { why: "other", ip: "" } },
      { space, state: "too_far", due: undefined, again: false, cancelled: false, last: undefined },
      { space, state: "no_worker", due: undefined, again: false, cancelled: false, last: { finished: at, outcome: "cancelled", worker: undefined, left: [], silent: false, cancelled: true, stopped: 0 } },
    ],
    busy: [{ ip: "192.0.2.7", port: 502, since: at, last: at }],
    inPlace: [{ ip: "192.0.2.7", transport: "udp", port: 53, protocol: "dns", since: at, last: at, listed: true }],
    forNetworks: [{ network: "192.0.2.0/24", transport: "tcp", port: 0, protocol: "", addresses: 3 }],
    ownPorts: [{ transport: "tcp", port: 53, by: { id: "u1", name: "alma" }, at }],
    cameras: { unavailable: false, allowed: true, by: undefined, at: undefined, ports: [554], looks: [{ space: { id: "lan", name: "LAN" }, port: 554, outcome: "no_decoder", codec: "H.264", at }] },
    vnc: { unavailable: false, allowed: true, by: { id: "u1", name: "alma" }, at, ports: [5900], looks: [{ space: { id: "lan", name: "LAN" }, port: 5900, outcome: "turned_away", reason: "busy", width: 0, height: 0, at, gone: true }] },
  });
  expect((await api.scans("usual")).settings).toEqual({ off: false, everyHours: 0, allPorts: false });
  await api.scanNow("d1");
  await api.scanAllPorts("d1");
  await api.cancelScan("d1");
  await api.updateScans("d1", { off: false, everyHours: 24, allPorts: true });
  await api.setOwnPort("d1", "udp", 53, true);
  await api.allowVnc("d1", true);
  await api.allowCamera("d1", false);
  expect(seen).toEqual(["d1", ["all", "d1"], ["cancelled", "d1"], ["d1", false, 24, true], ["d1", "udp", 53, true], ["d1", "vnc", true], ["d1", "camera", false]]);
});

test("what a person has said about a device is told apart from what it says itself, and can be sent back", async () => {
  const sent: unknown[] = [];
  const api = apiWith({}, {
    getDevice: () => ({ device: { deviceId: "d1", edits: { maker: "Philips", system: "debian" }, facts: { maker: { value: "Philips", source: "user" } } } }),
    updateDevice: (request) => { sent.push([request.maker, request.model, request.system]); return { device: { deviceId: "d1" } }; },
    listSystems: () => ({ systems: [{ key: "debian", name: "Debian" }] }),
  });
  const device = await api.device("d1");
  expect(device.facts.maker).toMatchObject({ value: "Philips", from: "person" });
  expect(device.edits).toMatchObject({ maker: "Philips", model: "", system: "debian" });
  await api.update("d1", { maker: "", system: "macos" });
  expect(sent).toEqual([["", undefined, "macos"]]); // what isn't set stays as it is
  expect(await api.systems()).toEqual([{ key: "debian", name: "Debian" }]);
});
