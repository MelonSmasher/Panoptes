import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import type { InPlace, OwnPort, Scans } from "../data/types";
import { createSampleApi } from "../data/sample";
import { renderSearch } from "../testing";

const at = "/device/dev_02/services";
const since = new Date(new Date().getFullYear(), 0, 2, 12);
const dns: InPlace = { ip: "192.0.2.7", transport: "udp", port: 53, protocol: "dns", since, last: new Date(new Date().getFullYear(), 0, 4, 12), listed: false };
const none: Scans = { settings: { off: false, everyHours: 0, allPorts: false }, scans: [], inPlace: [], forNetworks: [], ownPorts: [], busy: [] };

const showing = (more: Partial<Scans>) => ({ scans: async () => ({ ...none, ...more }) });

test("a port that isn't counted, once for both transports", async () => {
  renderSearch(at, showing({ inPlace: [dns, { ...dns, transport: "tcp" }] }));
  const words = (await screen.findByText(/isn't counted/)).closest("p")!.textContent;
  expect(words).toBe(
    "DNS on port 53 isn't counted. An address in the same network that nobody has gave the same answer over TCP and UDP, last on January 4, so something in between may be answering, such as the router. Whether this device has it too can't be told from here.",
  );
});

test("one that stays listed has nothing to say about it", async () => {
  renderSearch(at, showing({ inPlace: [{ ...dns, listed: true }] }));
  expect((await screen.findByText(/can't be checked since January 2/)).closest("p")!.textContent).toMatch(/It stays listed as it was before\.$/);
  expect(screen.queryByRole("button", { name: "This device really has it" })).toBeNull();
});

test("only one of the two stays listed", async () => {
  renderSearch(at, showing({ inPlace: [dns, { ...dns, transport: "tcp", listed: true }] }));
  expect((await screen.findByText(/isn't counted/)).closest("p")!.textContent).toMatch(/gave the same answer over UDP, last/);
  expect(screen.getByText(/can't be checked since/).closest("p")!.textContent).toMatch(/gave the same answer over TCP, last/);
  expect(screen.getAllByRole("button", { name: "This device really has it" })).toHaveLength(1);
});

test("a firewall that takes every connection", async () => {
  renderSearch(at, showing({ inPlace: [{ ...dns, transport: "tcp", port: 0, protocol: "" }] }));
  await screen.findByText("TCP ports that say nothing aren't counted, unless they were found before.");
  expect(screen.queryByRole("button", { name: "This device really has it" })).toBeNull();
});

test("the router's page names the networks", async () => {
  renderSearch(at, showing({ forNetworks: [{ network: "198.51.100.0/24", transport: "udp", port: 53, protocol: "<b>dns</b>", addresses: 1 }] }));
  await screen.findByText("Something may answer here in place of other devices.");
  expect(screen.getByRole("link", { name: /198\.51\.100\.0\/24/ }).closest("li")!.textContent).toBe("198.51.100.0/24: <b>dns</b> on port 53, over UDP, at 1 address");
});

test("somebody can say that the device really has it, and take that back", async () => {
  const user = userEvent.setup();
  let ownPorts: OwnPort[] = [];
  const setOwnPort = vi.fn(async (_: string, transport: OwnPort["transport"], port: number, own: boolean) => {
    ownPorts = own ? [...ownPorts, { transport, port, by: { id: "u1", name: "alma" }, at: since }] : ownPorts.filter((p) => p.transport !== transport);
  });
  renderSearch(at, { scans: async () => ({ ...none, inPlace: [dns, { ...dns, transport: "tcp" as const }], ownPorts }), setOwnPort });
  await user.click(await screen.findByRole("button", { name: "This device really has it" }));
  expect((await screen.findByText(/that this device really has port 53/)).closest("p")!.textContent).toBe("alma said on January 2 that this device really has port 53, over TCP and UDP. So it isn't compared.");
  expect(setOwnPort.mock.calls).toEqual([["dev_02", "udp", 53, true], ["dev_02", "tcp", 53, true]]);
  expect(document.activeElement).toBe(screen.getByText("Port 53 isn't compared from the next scan on."));
  expect(screen.queryByText(/isn't counted/)).toBeNull();
  await user.click(screen.getByRole("button", { name: "Take that back" }));
  await screen.findByText(/isn't counted/);
  await waitFor(() => expect(screen.queryByText(/that this device really has/)).toBeNull());
});

test("viewers can't", async () => {
  renderSearch(at, showing({ inPlace: [dns] }), fakeAuth({ signedIn: { role: "viewer" } }));
  await screen.findByText(/isn't counted/);
  expect(screen.queryByRole("button", { name: "This device really has it" })).toBeNull();
});

test("a machine's port that refused the last look says why, and only that one", async () => {
  const sample = createSampleApi();
  const { services } = await sample.device("dev_02");
  const quiet = (port: number) => ({ ...services.find((s) => s.source === "active")!, key: `tcp-${port}`, port, transport: "tcp", protocol: "", ip: "192.0.2.10" });
  const busy = [{ ip: "192.0.2.10", port: 502, since, last: since }];
  renderSearch(at, { ...showing({ busy }), device: async (id) => ({ ...(await sample.device(id)), services: [quiet(502), quiet(9999)] }) });
  const port = (n: number) => screen.findByRole("region", { name: `Port ${n}, unknown protocol` });
  await waitFor(async () => expect((await port(502)).textContent).toContain("It refused the last look. That's normal while somebody else is connected"));
  expect((await port(9999)).textContent).not.toContain("refused");
});
