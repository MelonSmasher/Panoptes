import { expect, test } from "vitest";
import { layOutBoard } from "../board";
import { connectionsOf, mostOf, nameOf, rootOf, topOf, wiring } from "../view";
import { createCampus } from "./campus";

test("the core wins over a hall full of access points, and every known cable starts on its switch", async () => {
  const { api, ports } = createCampus({ oneSite: true });
  const map = await api.map("site_campus");
  expect([map.nodes.length, map.links.length]).toEqual([410, 420]);
  expect(map.nodes.filter((n) => n.kind === "access_point")).toHaveLength(300);
  expect(rootOf(map, null)?.id).toBe("core-a");
  expect(nameOf(map.nodes.find((n) => n.id === "ap-7")!)).toBe("00:00:5e:00:53:1a");
  for (const root of map.nodes.filter((n) => n.polled)) {
    const connections = connectionsOf(map, root);
    const fronts = topOf(root, connections, ports.get(root.device!.id));
    const { cables } = wiring(connections, fronts, () => undefined);
    const sockets = connections.flatMap(({ here }) => here.members.length ? here.members : here.port ? [here.port] : []);
    expect(cables.flatMap((c) => c.ports), root.name).toEqual(sockets);
  }
});

test("a core at another site is a visitor without local ports", async () => {
  const { api } = createCampus();
  const sites = await api.sites();
  expect(sites.map((s) => s.id)).toEqual(["site_main", "site_north"]);
  for (const site of sites) {
    const map = await api.map(site.id);
    const visitors = map.nodes.filter((n) => n.otherSite);
    expect(visitors.map((n) => n.id).sort()).toEqual(site.id === "site_main" ? ["core-c"] : ["core-a", "core-b"]);
    expect(visitors.every((n) => n.ports.length === 0)).toBe(true);
    const ids = new Set(map.nodes.map((n) => n.id));
    expect(map.links.every(({ a, b }) => ids.has(a.node) && ids.has(b.node))).toBe(true);
  }
});

test("the drawing of every switch fits into a laptop's window, with its many access points together", async () => {
  const { api, ports } = createCampus({ oneSite: true });
  const map = await api.map("site_campus");
  const tooWide = map.nodes.filter((n) => n.polled).flatMap((root) => {
    const all = connectionsOf(map, root);
    const kinds = Map.groupBy(new Set(all.map((c) => c.node)), (n) => n.kind);
    const fronts = topOf(root, all, ports.get(root.device!.id));
    const { neighbors, cables } = wiring(all.filter((c) => kinds.get(c.node.kind)!.length <= mostOf(c.node.kind)), fronts, () => undefined);
    return [1360, 1060].flatMap((width) => (layOutBoard({ fronts, neighbors, cables, width }).width > width ? [`${root.name} at ${width}`] : []));
  });
  expect(tooWide).toEqual([]);
});
