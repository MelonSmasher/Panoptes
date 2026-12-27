// The page with what the server really answers about a made-up building. internal/api records it, and fails if that isn't what it says any more.
import { fromJson, type JsonValue } from "@bufbuild/protobuf";
import { createRouterTransport } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { TopologyService, WhatIfPulledResponseSchema } from "../../gen/panoptes/api/v1/topology_pb";
import { fakeAuth, page, renderApp } from "../../test/render";
import { createSamplePorts } from "../ports/data/sample";
import { PortsApiProvider } from "../ports/data/source";
import VlansPage from "../ports/vlans/VlansPage";
import "../search/testing"; // for what jsdom lacks
import recorded from "./data/recorded/vlan-off.json";
import { createSampleMap } from "./data/sample";
import { serverApi } from "./data/server";
import { MapApiProvider } from "./data/source";
import { VlanOffAnswer } from "./VlanOff";

const server = (name: keyof typeof recorded) => ({
  ...createSampleMap(),
  pull: serverApi(createRouterTransport(({ service }) => service(TopologyService, { whatIfPulled: () => fromJson(WhatIfPulledResponseSchema, recorded[name] as JsonValue) }))).pull,
});
const signedIn = { auth: fakeAuth({ signedIn: {} }) };

/** The lines of the table, with what stands in each cell. */
const lines = (vlan: number) => within(screen.getByRole("table", { name: `Loses VLAN ${vlan}` })).getAllByRole("row").slice(1).filter((r) => !r.closest(".opened") && !r.classList.contains("opened")).map((r) => [...r.children].map((c) => c.textContent));
const says = () => waitFor(() => [...document.querySelectorAll(".pulled__head > p")].map((p) => p.textContent) as [string, string?]);

test("all of the servers' VLAN: who needs them from other networks", async () => {
  const user = userEvent.setup();
  renderApp([page("/ports/vlans", () => <MapApiProvider value={server("servers")}><PortsApiProvider value={createSamplePorts()}><VlansPage /></PortsApiProvider></MapApiProvider>)], { at: "/ports/vlans?off=20&site=hq", ...signedIn });
  await screen.findByRole("table", { name: "Loses VLAN 20" });
  expect(await says()).toEqual(["dc-01, dhcp-1 and 2 other devices would be cut off"]);
  expect(lines(20)).toEqual([
    ["dc-01 critical", "1:3 of sw-server-01", "Directory, the only DNS server handed out in 2 other networks", "10.20.0.10"],
    ["dhcp-1", "1:7 of sw-server-01", "The only known DHCP server for 2 other networks", "10.20.0.12"],
    ["nps-01", "1:9 of sw-server-01", "2 devices signed in through it in 7 days", "10.20.0.14"],
    ["files-01", "1:12 of sw-server-01", "Files", "10.20.0.31"],
    ["core-north", "", "Gateway of 10.20.0.0/24", "10.20.0.1"],
    ["eye-main", "", "Eye, the only one that hears it", ""],
    ["10.20.0.0/24", "", "3 addresses given out", ""],
  ]);
  await user.click(screen.getByRole("button", { name: "dhcp-1" }));
  expect(within(screen.getByRole("table", { name: "Gives out addresses in 2 other networks" })).getAllByRole("row").slice(1).map((r) => r.textContent)).toEqual(["10.30.0.0/24140 addresses given out", "10.10.0.0/2497 addresses given out"]);
  expect(screen.getByText("Who else uses these isn't known.")).toBeTruthy();
  await user.click(screen.getByText("What isn't known"));
  expect(screen.getByText("Where dhcp-02 is isn't known.")).toBeTruthy();
});

const onPort = (name: keyof typeof recorded, vlan: number, on: string) =>
  renderApp([page("/", () => <MapApiProvider value={server(name)}><VlanOffAnswer pick={{ deviceId: "sw", port: "1:1", vlan }} on={on} close={() => {}} /></MapApiProvider>)], { at: "/", ...signedIn });

test("the clients' VLAN on the cable to a switch: whoever is behind it, and how their ports have it", async () => {
  onPort("clients", 10, "the cable to sw-annex-04");
  await screen.findByRole("table", { name: "Loses VLAN 10" });
  expect((await says())[0]).toBe("3 devices would be cut off, and ap-annex-03 would lose its management address");
  const table = screen.getByRole("table", { name: "Loses VLAN 10" });
  expect(within(table).getAllByRole("link", { name: /^(desk|prn)-annex/ }).map((a) => [...a.closest("tr")!.children].map((c) => c.textContent))).toEqual([
    ["desk-annex-02", "1:3", "Computer", "Untagged"], ["desk-annex-11", "1:7", "Computer", "Untagged"], ["prn-annex", "1:8", "Printer", "Untagged"],
  ]);
});

test("the guests' VLAN on an access point's port: which Wi-Fi uses it", async () => {
  onPort("access point", 30, "port 1:43");
  await screen.findByRole("table", { name: "Loses VLAN 30" });
  expect(await says()).toEqual(["ap-annex-03 would lose VLAN 30, which Wi-Fi Guests uses"]);
  expect(lines(30)).toEqual([["ap-annex-03", "1:43 of sw-annex-04", "Access point, nobody seen on it", "Tagged, keeps VLAN 10"]]);
});

test("a VLAN on a switch that doesn't say who's on it: nobody can say, and the page doesn't call it unused", async () => {
  onPort("unsaid", 88, "");
  await screen.findByText(/^It isn't known who/);
  await userEvent.setup().click(screen.getByText("What isn't known"));
  expect(screen.getByText("sw-library-02 doesn't say who's on it.")).toBeTruthy();
  expect(document.querySelector("main")!.textContent).not.toMatch(/Nobody|unused/);
});
