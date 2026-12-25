import { Code, ConnectError } from "@connectrpc/connect";
import type { DhcpSegment, Eye, Range, SettingsApi } from "../types";

const minute = 60_000;
const day = 24 * 60 * minute;

/** The DHCP servers on the networks of the sample's attached ranges. One of them doesn't belong there. */
export function sampleDhcp(now: number, eyes: () => Eye[], ranges: () => Range[]): Pick<SettingsApi, "dhcp" | "allowDhcpServer" | "removeDhcpServer"> {
  const ago = (ms: number) => new Date(now - ms);
  const known = new Map<string, Pick<DhcpSegment, "learning" | "servers" | "more" | "refused">>([
    [
      "vlan10",
      {
        learning: false,
        more: 0,
        refused: { times: 1284, last: ago(4 * minute) },
        servers: [
          { server: "192.0.2.1", allowed: true, first: ago(400 * day), last: ago(3 * minute) },
          { server: "0003000100005e005301", allowed: true, first: ago(200 * day), last: ago(41 * minute) },
          { server: "192.0.2.66", allowed: false, first: ago(26 * minute), last: ago(2 * minute) },
        ],
      },
    ],
    ["vlan40", { learning: true, more: 0, servers: [{ server: "203.0.113.1", allowed: true, first: ago(12 * minute), last: ago(12 * minute) }] }],
  ]);
  const all = (): DhcpSegment[] => {
    const segments = new Map<string, DhcpSegment>();
    for (const { settings, eye, site } of ranges()) {
      if (settings.reach.kind !== "attached") continue;
      const iface = settings.reach.interface;
      const key = `${eye.id} ${iface}`;
      const heard = known.get(iface) ?? { learning: true, more: 0, servers: [] };
      if (!segments.has(key)) segments.set(key, { eye, site: eyes().find((e) => e.id === eye.id)?.site ?? site, interface: iface, cidrs: [], ...heard });
      segments.get(key)!.cidrs.push(settings.cidr);
    }
    return [...segments.values()].sort((a, b) => a.eye.name.localeCompare(b.eye.name) || a.interface.localeCompare(b.interface));
  };
  const at = (iface: string) => {
    if (!known.has(iface)) known.set(iface, { learning: true, more: 0, servers: [] });
    return known.get(iface)!;
  };
  return {
    dhcp: async () => structuredClone(all()),
    async allowDhcpServer({ interface: iface }, given) {
      if (!/^(\d{1,3}\.){3}\d{1,3}$|^([0-9a-f]{2}[ :-]?){3,}$/i.test(given)) {
        throw new ConnectError("that's neither an IPv4 address nor a DUID, which is written in hexadecimal", Code.InvalidArgument);
      }
      const server = given.includes(".") ? given : given.replace(/[ :-]/g, "").toLowerCase();
      const segment = at(iface);
      segment.learning = false;
      const old = segment.servers.find((s) => s.server === server);
      if (old) old.allowed = true;
      else segment.servers.push({ server, allowed: true });
      segment.servers.sort((a, b) => Number(b.allowed) - Number(a.allowed));
      return structuredClone(old ?? { server, allowed: true });
    },
    async removeDhcpServer({ interface: iface }, server) {
      const segment = at(iface);
      const old = segment.servers.find((s) => s.server === server && s.allowed);
      if (!old) throw new ConnectError(`${server} isn't on this list`, Code.NotFound);
      if (old.last) old.allowed = false;
      else segment.servers.splice(segment.servers.indexOf(old), 1);
      segment.servers.sort((a, b) => Number(b.allowed) - Number(a.allowed));
    },
  };
}
