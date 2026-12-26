import type { Hit, SearchApi, Service } from "../../../search/data/types";
import type { Vulnerability } from "../../../search/data/vulnerabilities";
import { callsOf, type OpenApi } from "../openapi";
import type { Answer, ProgramsApi, Sight } from "../types";
// A test of the server's writes it, so it's always what the server sends.
import file from "./openapi.json?raw";
import address from "./openapi.json?url";

type Json = Record<string, unknown>;

const calls = callsOf(JSON.parse(file) as OpenApi);

/** What a row of either file begins with. */
const start = ({ id, name = "", site, firstSeen, lastSeen }: Hit) => ({ device_id: id, name, hostname: name, site: site?.name ?? "", first_seen: firstSeen.toISOString(), last_seen: lastSeen.toISOString(), incomplete: "false" });

class Refused extends Error {
  constructor(
    readonly status: number,
    readonly answer: Json,
  ) {
    super();
  }
}

const refuse = (status: number, code: string, message: string, more: Json = {}) => new Refused(status, { schema_version: 1, error: { code, message, ...more } });
const refuseLookup = (status: number, error: string) => new Refused(status, { schema_version: 1, error });

/** Answers from the sample's devices, in the form that the server's have. */
export function createSamplePrograms(search: SearchApi): ProgramsApi {
  async function found(values: Record<string, string>, size: number): Promise<{ query: string; total: number; hits: Hit[] }> {
    const { errors, normalized } = await search.parse(values.q ?? "");
    const [wrong] = errors;
    if (wrong) throw refuse(400, "bad_query", wrong.message, { ...(wrong.hint && { hint: wrong.hint }), at: [wrong.start, wrong.end] });
    const { devices, hits } = await search.search({ query: values.q ?? "", page: 1, pageSize: size, facets: [] });
    return { query: normalized, total: devices, hits };
  }

  async function host({ id }: Pick<Hit, "id">, sees: Sight[]): Promise<Json> {
    const d = await search.device(id);
    const vulns = sees.includes("vulnerabilities") ? (await search.vulnerabilities(id)).found : undefined;
    return {
      id: d.id,
      name: d.name ?? "",
      hostname: d.name ?? "",
      status: d.status,
      ...(d.site && { site: ref(d.site) }),
      names: d.hostnames.map(({ name, reports }) => ({ name, source: reports[0]?.method ?? "user" })),
      addresses: d.bindings.filter((b) => !b.to).map((b) => ({ ip: b.ip, address_space: ref(b.space), current: true, contested: false, first_seen: b.from, last_seen: d.lastSeen })),
      macs: d.macs.map((m) => m.mac),
      vendors: [...new Set(d.macs.flatMap((m) => m.vendor ?? []))],
      randomized: d.macs.some((m) => m.randomized),
      known: d.edits.known,
      tags: d.edits.tags,
      rule_tags: d.ruleTags,
      first_seen: d.firstSeen,
      last_seen: d.lastSeen,
      switch_ports: [],
      services: d.services.map((s) => service(s, vulns)),
      ...(vulns && { vulnerabilities: [] }),
      incomplete: false,
      ...(sees.includes("notes") && { notes: d.edits.notes }),
    };
  }

  async function lookup(ip: string, sees: Sight[]): Promise<Json> {
    if (!/^[\d.]+$|:/.test(ip)) throw refuseLookup(400, `${JSON.stringify(ip)} isn't an IP address`);
    const { hits } = await search.search({ query: `ip:"${ip}"`, page: 1, pageSize: 1, facets: [] });
    const results = await Promise.all(
      hits.map(async (hit) => {
        const d = await search.device(hit.id);
        const space = hit.addresses.find((a) => a.ip === ip)?.space ?? hit.addresses[0]!.space;
        return {
          aspace: ref(space),
          stale: false,
          contested: false,
          address_last_seen: d.lastSeen,
          device_id: d.id,
          status: d.status,
          hostnames: d.hostnames.map((h) => h.name),
          macs: d.macs.map((m) => m.mac),
          vendors: [...new Set(d.macs.flatMap((m) => m.vendor ?? []))],
          randomized: d.macs.some((m) => m.randomized),
          site: d.site ? ref(d.site) : null,
          tags: d.edits.tags,
          rule_tags: [],
          known: d.edits.known,
          first_seen: d.firstSeen,
          last_seen: d.lastSeen,
          locations: [],
          ...(sees.includes("services") && { services: d.services.filter((s) => s.ip).map(({ port, transport, protocol }) => ({ port, transport, protocol, cpes: [] })) }),
          ...(sees.includes("vulnerabilities") && { vulns: (await search.vulnerabilities(hit.id)).found.map(({ id, severity, exploited, matches }) => ({ id, kev: Boolean(exploited), severity, confidence: matches.some((m) => m.likely) ? "likely" : "possible", ports: [...new Set(matches.map((m) => m.port))] })) }),
        };
      }),
    );
    return { ip, results };
  }

  const answers: Record<string, (values: Record<string, string>, sees: Sight[], body: string) => Promise<Json | string>> = {
    async search(values, sees) {
      const limit = Number(values.limit ?? 50);
      if (!(limit >= 1 && limit <= 100)) throw refuse(400, "bad_limit", "limit is from 1 to 100 devices");
      const { query, total, hits } = await found(values, limit);
      const more = total > hits.length;
      return { schema_version: 1, query, found: total, more, ...(more && { cursor: "c2FtcGxlLWN1cnNvcg" }), devices: await Promise.all(hits.map((hit) => host(hit, sees))) };
    },
    async count(values) {
      const { query, total } = await found(values, 1);
      return { schema_version: 1, query, found: total };
    },
    async device({ id }, sees) {
      try {
        return { schema_version: 1, device: await host({ id: id! }, sees) };
      } catch {
        throw refuse(404, "no_device", "there's no such device, or not any more");
      }
    },
    async export(values) {
      const { hits } = await found(values, 1000);
      const rows: Record<string, string>[] =
        values.per === "service"
          ? hits.flatMap((hit) => hit.open.map(({ port, transport }) => ({ ...start(hit), port: String(port), transport })))
          : hits.map((hit) => ({
              ...start(hit),
              status: hit.status,
              ip_addresses: hit.addresses.map((a) => a.ip).join(" "),
              mac_addresses: hit.macs.join(" "),
              vendors: hit.vendors.join(", "),
              tags: hit.tags.join(" "),
              open_ports: hit.open.map((o) => o.port).join(" "),
            }));
      const columns = calls.find((call) => call.id === "export")!.columns!.of.find((c) => c.value === (values.per ?? "device"))!.names;
      const lines = [columns, ...rows.map((row) => columns.map((column) => row[column] ?? ""))];
      if (values.end === "1") lines.push(columns.map((_, i) => ["end", String(rows.length), String(hits.length)][i] ?? ""));
      return lines.map((row) => row.map((cell) => (/[",\n]/.test(cell) ? `"${cell.replaceAll('"', '""')}"` : cell)).join(",") + "\n").join("");
    },
    async lookup({ ip }, sees) {
      const answer = await lookup(ip!, sees);
      if ((answer.results as unknown[]).length === 0) throw new Refused(404, { schema_version: 1, ...answer });
      return { schema_version: 1, ...answer };
    },
    async lookupMany(_, sees, body) {
      const { ips = [] } = JSON.parse(body) as { ips?: string[] };
      if (ips.length === 0) throw refuseLookup(400, "a request is for 1 to 1000 addresses");
      return { schema_version: 1, lookups: await Promise.all(ips.map((ip) => lookup(ip, sees))) };
    },
  };

  return {
    file: address,
    calls: async () => structuredClone(calls),
    async tryCall({ id, values, body, sees }): Promise<Answer> {
      const base = { cut: false, headers: [], tookMs: 23 };
      try {
        const answer = await answers[id]!(values, sees, body);
        if (typeof answer === "string") {
          const count = String((await found(values, 1)).total);
          return { ...base, status: 200, json: false, body: answer, headers: [{ name: "Panoptes-Devices", value: count }, { name: "Panoptes-Found", value: count }] };
        }
        return { ...base, status: 200, json: true, body: JSON.stringify(answer) };
      } catch (err) {
        if (!(err instanceof Refused)) throw err;
        return { ...base, status: err.status, json: true, body: JSON.stringify(err.answer) };
      }
    },
  };
}

const brief = ({ id, severity, exploited, matches }: Vulnerability) => ({ id, severity, confidence: matches.some((m) => m.likely) ? "likely" : "possible", exploited: Boolean(exploited) });

const ref = ({ id, name }: { id: string; name: string }) => ({ id, name });

function service({ port, transport, protocol, source, ip, product, version, data, page, passedOn, firstSeen, lastSeen }: Service, vulns?: Vulnerability[]): Json {
  const own = { port, transport, ...(protocol && { protocol }), source, ...(ip && { ip }), ...(product && { product }), ...(version && { version }), ...(passedOn && { passed_on: true }), ...(data && { banner: data }) };
  return { ...own, ...(page?.title && { http_title: page.title }), first_seen: firstSeen, last_seen: lastSeen, ...(vulns && { vulnerabilities: vulns.filter((v) => v.matches.some((m) => m.port === port)).map(brief), vulnerabilities_checked: Boolean(version) }) };
}
