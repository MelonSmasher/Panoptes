import { describe, expect, test } from "vitest";
import { createSampleApi } from ".";
import { parseQuery } from "./parse";

const api = createSampleApi(Date.UTC(2026, 11, 1));

/** The parsed query in one line, as in internal/query's golden files. */
function meaning(query: string): string {
  const { parsed } = parseQuery(query);
  if (parsed.errors.length > 0) return parsed.errors.map((e) => `${e.start}-${e.end} ${e.code}`).join("; ");
  return parsed.alternatives
    .map(({ device, present, absent }) =>
      [
        ...device.filter((t) => !t.implied).map((t) => t.text),
        ...present.map((o) => `${o.subject}[${o.terms.map((t) => t.text).join(" ")}]`),
        ...absent.map((o) => `no ${o.subject}[${o.terms.map((t) => t.text).join(" ")}]`),
      ].join(" "),
    )
    .join(" | ");
}

describe("the sample parser agrees with the server's on", () => {
  test.each([
    ["ssh -port:22", "ssh no service[port:22] | service[ssh -port:22]"],
    ["port:22 port:3389", "service[port:22] service[port:3389]"],
    ["port:3389 -port:22", "service[port:3389] no service[port:22]"],
    ["-port:22 -protocol:ssh", "no service[port:22] no service[protocol:ssh]"],
    ["net:192.0.2.0/24 aspace:main port:22", "binding[net:192.0.2.0/24 aspace:main] service[port:22]"],
    ["port:443 -protocol:https", "service[port:443 -protocol:http+ssl]"],
    ["port:443 protocol:http OR protocol:ssl", "service[port:443 protocol:http] | service[port:443 protocol:ssl]"],
    ["(a b) OR c", "a b | c"],
    ["192.0.2.9", "binding[ip:192.0.2.9]"],
    ["2001:DB8:0:0::1", "binding[ip:2001:db8::1]"],
    ["0000.5e00.5301", "mac:00:00:5e:00:53:01"],
    ["dhcp.fingerprint:1,3,6", 'dhcp.fingerprint:"1,3,6"'],
    ["country:US", "0-7 dropped_filter"],
    ["switch:sw-1 vlan:30 port:22", "location[switch:sw-1 vlan:30] service[port:22]"],
    ["vlan:30 vlan:40", "location[vlan:30] location[vlan:40]"],
    ["prot:22", "0-4 unknown_filter"],
    ["port:22,>8000", "0-13 mixed_list"],
    ["port:70000", "5-10 bad_value"],
    ['hash:"-1806681869"', 'service[hash:"-1806681869"]'],
    ["-(a b)", "2-5 negated_group"],
    ["a OR", "2-4 syntax"],
    ["vendor:", "0-7 bad_value"],
    ["", ""],
  ])("%s", (query, want) => {
    expect(meaning(query)).toBe(want);
  });

  test("the limit to recently seen devices", () => {
    const full = (query: string) => parseQuery(query).parsed.normalized;
    expect(full("vendor:x")).toBe("vendor:x last_seen:<30d");
    expect(full("a OR b")).toBe("(a OR b) last_seen:<30d");
    expect(full("status:stale")).toBe("status:stale");
    expect(full("ip:192.0.2.1")).toBe("ip:192.0.2.1");
    expect(full("ip:192.0.2.1 OR a")).toBe("ip:192.0.2.1 OR (a last_seen:<30d)");
  });
});

describe("the sample API", () => {
  const search = (query: string, page = 1) =>
    api.search({ query, page, pageSize: 20, facets: [{ filter: "port", size: 10 }, { filter: "site", size: 2 }] });

  test("counts devices, and gives facets for what the query is about", async () => {
    const found = await search("mdns.service:_ipp._tcp");
    expect(found.devices).toBe(3);
    // Only the ports that printing is on, not every port the printers have.
    expect(found.facets[0]).toEqual({ filter: "port", buckets: [{ value: "631", devices: 3 }] });
  });

  test("a technology version counts only devices that report it, including when given just its name or a prefix", async () => {
    const facet = async (query: string) => api.search({ query, page: 1, pageSize: 20, facets: [{ filter: "http.component", size: 10 }, { filter: "http.component_version", size: 10 }] });
    const result = await facet("http.component:jquery");
    expect(result.devices).toBeGreaterThan(1);
    expect(result.facets[0]!.buckets.find((b) => b.value === "jQuery")?.devices).toBe(result.devices);
    expect(result.facets[1]!.buckets).toEqual([{ value: "jQuery 3.6.0", devices: 1 }]);
    for (const query of ["http.component_version:jquery", 'http.component_version:"jQuery 3"', 'http.component_version:"jQuery 3.6.0"', 'http.component:"jQuery 3.6"']) {
      expect((await facet(query)).hits.map((h) => h.name), query).toEqual(["tank"]);
    }
    for (const term of ["j", "jQuery UI", "jQuery 3.60", "jQuery 3.6.0.1"]) expect((await facet(`http.component_version:"${term}"`)).devices, term).toBe(0);
  });

  test("finds what's on a switch port, by the switch's name or its ID", async () => {
    for (const name of ["sw-office", "dev_sw_office"]) {
      const { hits } = await search(`switch:${name} switch.port:Gi1/0/2`);
      expect(hits.map((h) => h.name)).toEqual(["tank"]);
    }
  });

  test("puts what matched first, and says where the words are", async () => {
    const [hit] = (await search("quillon")).hits;
    const { service, matched, marks } = hit!.services[0]!;
    expect(matched).toBe(true);
    expect(marks.map((m) => service.data.slice(m.start, m.end))).toContain("Quillon");
  });

  test("goes through the results a page at a time", async () => {
    const pages = await Promise.all([1, 2, 3, 4].map((page) => search("", page)));
    const total = pages[0]!.devices;
    expect(pages[0]!.lastPage).toBe(Math.ceil(total / 20));
    expect(new Set(pages.flatMap((p) => p.hits.map((h) => h.id))).size).toBe(total);
  });

  test("names the device that alone holds an address", async () => {
    expect((await search("198.51.100.41")).onlyHolder).toBeDefined();
    expect((await search("ip:198.51.100.41")).onlyHolder).toBeUndefined();
    expect((await search("192.0.2.51")).onlyHolder).toBeUndefined(); // two address spaces
  });

  test("finds nothing for a query with a mistake", async () => {
    expect(await search("(a")).toMatchObject({ devices: 0, hits: [] });
  });

  test("leaves visitors out, unless they're asked for", async () => {
    const devices = async (query: string) => (await search(query)).devices;
    const [visitors, others] = [await devices("visitor:true"), await devices("visitor:false")];
    expect(visitors).toBeGreaterThan(0);
    expect(await devices("")).toBe(others);
    expect(await devices("visitor:true,false")).toBe(visitors + others);
    expect(await devices("net:203.0.113.0/24")).toBeLessThan(await devices("net:203.0.113.0/24 visitor:true"));
    const { hits } = await search("visitor:true");
    expect((await search(hits[0]!.addresses[0]!.ip)).hits.map((h) => h.id)).toEqual([hits[0]!.id]);
  });

  test("finds devices by their kind", async () => {
    const { hits } = await search("device.type:printer");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.every((h) => h.type === "printer")).toBe(true);
  });

  test("keeps edits, and gives the reported name back when a name is cleared", async () => {
    const own = createSampleApi();
    expect((await own.update("dev_02", { name: "vault" })).name).toBe("vault");
    expect((await own.device("dev_02")).name).toBe("vault");
    expect((await own.update("dev_02", { name: "" })).name).toBe("tank");
  });
});

test("what a device is and runs can be searched for, and what's only probable apart from it", async () => {
  const api = createSampleApi();
  const found = async (query: string) => (await api.search({ query, page: 1, pageSize: 100, facets: [] })).hits.map((h) => h.name);
  const [certain, probable, family, port, maker, word] = await Promise.all(["os:windows", "os.probably:windows", "os:linux visitor:true", "service.os:windows", "maker:northgate", "northgate"].map(found));
  expect(certain).toContain("ws-alder");
  expect(probable).toContain("ws-birch");
  expect(certain!.filter((name) => probable!.includes(name))).toEqual([]);
  expect(family!.some((name) => name?.startsWith("Pixel-"))).toBe(true); // Android is Linux
  expect(port).toContain("ws-alder");
  expect(maker).toContain("ap-lobby");
  expect(word).toEqual(expect.arrayContaining(maker!));
});

test("a result leaves out that something is no virtual machine, and a correction keeps the signs", async () => {
  const api = createSampleApi();
  const [found] = (await api.search({ query: "hostname:ws-pine", page: 1, pageSize: 5, facets: [] })).hits;
  expect(found!.facts.virtual?.key).toBe("proxmox");
  const corrected = await api.update(found!.id, { virtual: "no" });
  expect([corrected.facts.virtual!.key, corrected.facts.virtual!.reasons.length]).toEqual(["no", 1]);
  expect((await api.search({ query: "hostname:ws-pine", page: 1, pageSize: 5, facets: [] })).hits[0]!.facts.virtual).toBeUndefined();
});
