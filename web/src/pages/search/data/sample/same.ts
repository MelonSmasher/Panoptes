import { Code, ConnectError } from "@connectrpc/connect";
import type { Decision, Outline, Part, SameDeviceApi } from "../same";
import type { Named, TimelineEntry } from "../types";
import type { SampleDevice } from "./devices";

/** A decision with what there was before it. */
interface Made extends Omit<Decision, "what" | "other" | "canUndo"> {
  kind: "merge" | "split" | "apart";
  /** The one that it's about, and the one that's gone, new, or not the same. */
  one: SampleDevice;
  two: SampleDevice;
  before: SampleDevice[];
}

/** Two that answer for each other's addresses, and the two network cards of the computer that an eye runs on. */
const signs: { two: [string, string]; sharedIps?: string[]; eye?: Named }[] = [
  { two: ["dev_10", "dev_11"], sharedIps: ["198.51.100.200", "198.51.100.204"] },
  { two: ["dev_0e", "dev_0f"], eye: { id: "eye_eye-office", name: "eye-office" } },
];

const refuse = (message: string) => new ConnectError(message, Code.FailedPrecondition);

/** Decisions about the sample devices. They change the list of them, and find still has those that were merged. */
export function sampleSame(devices: SampleDevice[], byId: (id: string) => SampleDevice): SameDeviceApi & { find(id: string): SampleDevice } {
  const made: Made[] = [];
  const partOf = new Map<string, string>();
  let last = 0;

  const find = (id: string): SampleDevice => (partOf.has(id) ? find(partOf.get(id)!) : byId(id));
  const label = (d: SampleDevice) => (d.dhcp.find((f) => f.filter === "dhcp.hostname")?.value ?? "").toLowerCase();
  const put = (d: SampleDevice) => {
    const at = devices.findIndex((x) => x.id === d.id);
    if (at >= 0) devices[at] = d;
    else devices.push(d);
  };
  const drop = (id: string) => devices.splice(devices.findIndex((d) => d.id === id), 1);

  /** Their timelines say so too, also those that come back when it's undone. */
  function tell({ kind, one, two, before }: Made, undone: boolean) {
    const say = (id: string, what: Extract<TimelineEntry, { kind: "decided" }>["what"], other: SampleDevice, gone = false) =>
      new Set([one, two, ...before].filter((d) => d.id === id).map((d) => d.timeline)).forEach((list) =>
        list.unshift({ kind: "decided", at: new Date(), by: "you", undone, what, other: { id: gone ? "" : other.id, name: other.name ?? "" } }),
      );
    say(one.id, kind === "merge" ? "merged" : kind === "split" ? "split_off" : "kept_apart", two, kind !== "apart" && (kind === "merge") !== undone);
    say(two.id, kind === "merge" ? "merged_into" : kind === "split" ? "split_from" : "kept_apart", one);
  }

  function note(decision: Omit<Made, "id" | "at" | "by">): string {
    made.unshift({ id: `decision_${++last}`, at: new Date(), by: "you", ...decision });
    tell(made[0]!, false);
    return made[0]!.id;
  }

  function joined(id: string, other: string): { merged: SampleDevice; gone: SampleDevice; swapped: boolean } {
    let [stays, goes] = [find(id), find(other)];
    if (stays.id === goes.id) throw refuse("that's one device already");
    if (stays.site?.id !== goes.site?.id) throw refuse(`one is at ${stays.site?.name} and the other at ${goes.site?.name}, so they can't be the same device`);
    if (stays.polled && goes.polled) throw refuse("both are switches or routers that Panoptes reads; if they're one, delete one of them there first");
    const swapped = goes.polled || (stays.macs.length === 0 && goes.macs.length > 0);
    if (swapped) [stays, goes] = [goes, stays];
    if (stays.macs.length === 0) throw refuse("nobody knows a MAC address of either, so Panoptes couldn't recognize the device");
    const hostnames = [...stays.hostnames, ...goes.hostnames.filter((h) => !stays.hostnames.some((x) => x.name === h.name)).map((h) => ({ ...h, primary: false }))];
    const merged: SampleDevice = {
      ...stays,
      name: stays.name ?? goes.name,
      firstSeen: new Date(Math.min(stays.firstSeen.getTime(), goes.firstSeen.getTime())),
      lastSeen: new Date(Math.max(stays.lastSeen.getTime(), goes.lastSeen.getTime())),
      hostnames,
      macs: [...stays.macs, ...goes.macs],
      bindings: [...stays.bindings, ...goes.bindings].toSorted((a, b) => Number(a.to !== undefined) - Number(b.to !== undefined)),
      services: [...stays.services, ...goes.services],
      locations: [...stays.locations, ...goes.locations],
      edits: {
        ...stays.edits,
        tags: [...new Set([...stays.edits.tags, ...goes.edits.tags])],
        notes: [stays.edits.notes, goes.edits.notes].filter(Boolean).join("\n\n"),
        known: stays.edits.known || goes.edits.known,
      },
      timeline: [{ kind: "merged", at: new Date(), other: goes.id }, ...[...stays.timeline, ...goes.timeline].toSorted((a, b) => b.at.getTime() - a.at.getTime())],
    };
    return { merged, gone: goes, swapped };
  }

  /** The addresses of a merged device go by the order that they were merged in: each MAC address has the ones from its device. */
  function outline(d: SampleDevice): Outline {
    const open = d.bindings.filter((b) => !b.to);
    const seen = d.macs.length > 0 ? d.macs[0]!.mac : undefined;
    const macOf = (ip: string) => made.filter((m) => m.kind === "merge" && m.two.bindings.some((b) => b.ip === ip)).map((m) => m.two.macs[0]?.mac)[0];
    const merged = (ip: string) => made.some((m) => m.kind === "merge" && m.two.bindings.some((b) => b.ip === ip));
    return {
      id: d.id, name: d.name ?? open[0]?.ip ?? "", status: d.status, names: d.hostnames.map((h) => h.name), tags: d.edits.tags,
      macs: d.macs.map(({ mac, vendor }) => ({ mac, vendor })),
      ips: open.map(({ ip, space }) => ({ ip, space, mac: merged(ip) ? macOf(ip) : seen })),
    };
  }

  function parted(id: string, off: Part[]): { left: SampleDevice; made: SampleDevice } {
    const d = find(id);
    const { ips } = outline(d);
    const goes = (mac?: string, ip?: string) => off.some((p) => (p.mac ? p.mac === mac : p.ip === ip && !mac));
    const macs = d.macs.filter((m) => goes(m.mac));
    if (off.length === 0) throw new ConnectError("say what to split off: between 1 and 200 addresses", Code.InvalidArgument);
    if (macs.length === d.macs.length) throw refuse("nothing would be left of the device: it needs a MAC address");
    const own = (ip: string) => goes(ips.find((x) => x.ip === ip)?.mac, ip);
    const [mine, rest] = [d.bindings.filter((b) => own(b.ip)), d.bindings.filter((b) => !own(b.ip))];
    return {
      left: { ...d, macs: d.macs.filter((m) => !macs.includes(m)), bindings: rest },
      made: { ...d, id: `${d.id}_part${last + 1}`, macs, bindings: mine, services: [], locations: [], timeline: [], polled: false, edits: { name: "", tags: [], notes: "", known: false, type: "", maker: "", model: "", system: "", virtual: "", reverseProxy: "" } },
    };
  }

  const about = (m: Made, id: string) => find(m.one.id).id === id || (m.kind !== "merge" && find(m.two.id).id === id);

  return {
    find,
    async likelySame(ids) {
      const apart = (a: string, b: string) => made.some((m) => m.kind !== "merge" && [find(m.one.id).id, find(m.two.id).id].toSorted().join() === [a, b].toSorted().join());
      return ids.flatMap((id) => {
        const d = devices.find((x) => x.id === id);
        if (!d) return [];
        const sign = (x: SampleDevice) => signs.find(({ two }) => x.id !== id && two.every((one) => [id, x.id].includes(find(one).id)));
        const named = (x: SampleDevice) => (label(d) && label(x) === label(d) ? label(d) : undefined);
        return devices
          .filter((x) => x.id !== id && (named(x) || sign(x)) && x.site?.id === d.site?.id && !apart(id, x.id))
          .map((x) => ({
            id, other: { id: x.id, name: x.name ?? "" }, otherIp: x.bindings.find((b) => !b.to)?.ip, otherMac: x.macs[0]?.mac, otherVendor: x.macs[0]?.vendor,
            name: named(x), sharedIps: sign(x)?.sharedIps ?? [], eye: sign(x)?.eye, atOnce: true,
          }));
      });
    },
    async decisions(id) {
      const device = find(id);
      const list = made.filter((m) => about(m, device.id));
      return structuredClone({
        device: outline(device),
        decisions: list.map(({ id: decision, at, by, kind, one, two, macs, ips }, i): Decision => {
          const first = find(one.id).id === device.id;
          const other = first ? two : one;
          return {
            id: decision, at, by, macs, ips, other: { id: other.id, name: other.name ?? "" }, what: kind === "merge" ? "merged" : kind === "apart" ? "kept_apart" : first ? "split_off" : "split_from",
            canUndo: kind === "apart" || !list.slice(0, i).some((m) => m.kind !== "apart" && !m.itself),
          };
        }),
      });
    },
    async previewMerge(id, other) {
      const { merged, gone, swapped } = joined(id, other);
      return structuredClone({ merged: { ...outline(merged), ips: [...outline(find(merged.id)).ips, ...outline(gone).ips] }, swapped });
    },
    async merge(id, other) {
      const { merged, gone } = joined(id, other);
      const { ips } = outline(gone);
      const before = [find(merged.id), gone];
      for (const m of made.filter((m) => m.kind === "apart" && [m.one.id, m.two.id].every((x) => before.some((d) => d.id === x)))) made.splice(made.indexOf(m), 1);
      const decision = note({ kind: "merge", one: merged, two: gone, before, macs: gone.macs.map((m) => m.mac), ips: gone.macs.length > 0 ? [] : ips.map((x) => x.ip) });
      put(merged);
      drop(gone.id);
      partOf.set(gone.id, merged.id);
      return { id: merged.id, decision };
    },
    async keepApart(id, other) {
      return note({ kind: "apart", one: find(id), two: find(other), before: [], macs: [], ips: [] });
    },
    previewSplit: async (id, off) => structuredClone({ off: { ...outline(parted(id, off).made), id: "" }, shared: [] }),
    async split(id, off) {
      const before = [find(id)];
      const { left, made: fresh } = parted(id, off);
      const decision = note({ kind: "split", one: left, two: fresh, before, macs: off.flatMap((p) => p.mac ?? []), ips: off.flatMap((p) => p.ip ?? []) });
      put(left);
      put(fresh);
      return { id: fresh.id, decision, shared: [] };
    },
    async undo(id) {
      const at = made.findIndex((m) => m.id === id);
      const [undone] = made.splice(at, at < 0 ? 0 : 1);
      if (!undone) throw new ConnectError("there's no such decision", Code.NotFound);
      if (undone.kind === "merge") partOf.delete(undone.two.id);
      if (undone.kind === "split") drop(undone.two.id);
      undone.before.forEach(put);
      tell(undone, true);
      // A laptop uses the same address with its cable and with its Wi-Fi.
      const used = undone.kind === "merge" && label(undone.one) && label(undone.one) === label(undone.two) ? undone.two.bindings.filter((b) => !b.to) : [];
      return { shared: used.map(({ ip, space }) => ({ ip, space, from: undone.at, to: new Date() })) };
    },
  };
}
