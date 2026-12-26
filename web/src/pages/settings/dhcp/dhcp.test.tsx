import { Code, ConnectError } from "@connectrpc/connect";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { macInDuid } from "../../search/parts/dhcp";
import { createSampleSettings } from "../data/sample";
import type { DhcpSegment } from "../data/types";
import { renderSettings } from "../testing";

const minutesAgo = (n: number) => new Date(Date.now() - n * 60_000);
const segment = (cidr: string, more: Partial<DhcpSegment> = {}): DhcpSegment => ({
  eye: { id: "e", name: "eye-north" }, site: { id: "s", name: "Office" }, interface: "vlan10", cidrs: cidr ? [cidr] : [], learning: false, servers: [], more: 0, ...more,
});
const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

test("shows who hands out addresses, and who nobody knows", async () => {
  renderSettings("/settings/dhcp");
  const known = await row("192.0.2.1");
  expect(known.textContent).toContain("Last heard 3 minutes ago, the first time 1 year ago");
  expect(known.textContent).not.toContain("Not approved");
  const unknown = await row("192.0.2.66");
  expect(within(unknown).getByText("Not approved: nobody has said that it belongs here")).toBeTruthy();
  expect(within(unknown).queryByRole("button", { name: /^Take it off/ })).toBeNull();
  expect((await row("0003000100005e005301")).textContent).toContain("Its ID has the MAC address 00:00:5e:00:53:01 in it");
  expect(screen.getByRole("region", { name: "203.0.113.0/24" }).textContent).toMatch(/It's still finding out who belongs here/);
});

test("one press says that a server belongs there, and another takes it off again", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const allowDhcpServer = vi.fn(sample.allowDhcpServer);
  renderSettings("/settings/dhcp", { api: { ...sample, allowDhcpServer } });
  await user.click(await screen.findByRole("button", { name: "This server belongs here 192.0.2.66" }));
  await screen.findByText("192.0.2.66 belongs on 192.0.2.0/24 and 2001:db8:10::/64 from now on, so there are no more alerts about it.");
  expect(allowDhcpServer.mock.calls[0]![0]).toMatchObject({ interface: "vlan10", eye: { name: "eye-office" } });
  await user.click(await screen.findByRole("button", { name: "Take it off the list 192.0.2.66" }));
  expect(screen.getByText("The next time it's heard, there's an alert about it.")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Take it off the list" }));
  await screen.findByText("192.0.2.66 isn't on the list any more.");
  await screen.findByRole("button", { name: "This server belongs here 192.0.2.66" });
});

test("says so before the last one goes, and once there's none", async () => {
  const user = userEvent.setup();
  const servers = [{ server: "192.0.2.1", allowed: true, last: minutesAgo(3) }];
  let list = [segment("192.0.2.0/24", { servers })];
  renderSettings("/settings/dhcp", {
    api: {
      dhcp: async () => list,
      removeDhcpServer: async () => {
        list = [segment("192.0.2.0/24", { servers: [{ ...servers[0]!, allowed: false }] })];
      },
    },
  });
  await user.click(await screen.findByRole("button", { name: /^Take it off/ }));
  expect(screen.getByText(/^It's the only one on the list\. Without any, nobody is alerted/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Take it off the list" }));
  await screen.findByText(/Nobody belongs here, so there are no alerts about any of them\./);
});

test("whoever adds the right server ends the time in which everybody counts", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/dhcp");
  const network = await screen.findByRole("region", { name: "203.0.113.0/24" });
  expect(network.textContent).toContain("Add the right server to end that now.");
  await user.click(screen.getByRole("button", { name: "Add a server" }));
  await user.selectOptions(await screen.findByLabelText("Network"), screen.getByRole("option", { name: /^203\.0\.113\.0\/24/ }));
  await user.type(screen.getByLabelText("Server"), "203.0.113.2{Enter}");
  await screen.findByText("203.0.113.2 belongs on 203.0.113.0/24 from now on.");
  await row("203.0.113.2");
  expect(screen.getByRole("region", { name: "203.0.113.0/24" }).textContent).not.toContain("It's still finding out");
});

test("a server can be there before anybody has heard it", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const allowDhcpServer = vi.fn(sample.allowDhcpServer);
  renderSettings("/settings/dhcp", { api: { ...sample, allowDhcpServer } });
  await user.click(await screen.findByRole("button", { name: "Add a server" }));
  await user.selectOptions(await screen.findByLabelText("Network"), "192.0.2.0/24 and 2001:db8:10::/64, vlan10 of eye-office");
  await user.type(screen.getByLabelText("Server"), "the new one{Enter}");
  await screen.findByText(/^That's neither an IPv4 address nor a DUID/);
  await user.clear(screen.getByLabelText("Server"));
  await user.type(screen.getByLabelText("Server"), " 00:03:00:01:00:00:5e:00:53:02{Enter}");
  await screen.findByText("0003000100005e005302 belongs on 192.0.2.0/24 and 2001:db8:10::/64 from now on.");
  expect(allowDhcpServer).toHaveBeenLastCalledWith(expect.objectContaining({ interface: "vlan10" }), "00:03:00:01:00:00:5e:00:53:02");
  expect((await row("0003000100005e005302")).textContent).toContain("Hasn't been heard yet");
});

test("networks with a stranger come first, and those with nothing to say are one line", async () => {
  const quiet = Array.from({ length: 30 }, (_, i) => segment(`198.51.100.${i * 8}/29`, { interface: `q${i}`, learning: true }));
  const known = [{ server: "192.0.2.1", allowed: true, last: minutesAgo(1) }];
  renderSettings("/settings/dhcp", {
    api: {
      dhcp: async () => [
        ...quiet,
        segment("192.0.2.0/25", { interface: "a", servers: known }),
        segment("", { interface: "b", servers: [...known, { server: "192.0.2.9", allowed: false, last: minutesAgo(1) }], more: 14 }),
      ],
    },
  });
  await screen.findByRole("heading", { name: "Nothing heard yet on 30 other networks" });
  expect(screen.getAllByRole("region").map((r) => r.getAttribute("aria-labelledby") && within(r).getAllByRole("heading")[0]!.textContent).filter(Boolean)).toEqual(["b of eye-north", "192.0.2.0/25", "Nothing heard yet on 30 other networks", "Names from leases"]);
  // What needs somebody to decide comes first there, too.
  expect(within(screen.getByRole("region", { name: "b of eye-north" })).getAllByRole("listitem").map((li) => li.querySelector("h3")!.textContent)).toEqual(["192.0.2.9", "192.0.2.1"]);
  expect(screen.getByText(/^And 14 more that nobody knows, heard longer ago\./)).toBeTruthy();
  expect(screen.getByText(/^198\.51\.100\.0\/29 at Office, .*, and 10 more$/)).toBeTruthy();
});

test("says that somebody makes up servers, and puts that network first", async () => {
  const known = [{ server: "192.0.2.1", allowed: true, last: minutesAgo(1) }];
  renderSettings("/settings/dhcp", {
    api: {
      dhcp: async () => [
        segment("192.0.2.0/25", { interface: "a", servers: known }),
        segment("192.0.2.128/25", { interface: "b", servers: known, refused: { times: 1284, last: minutesAgo(4) } }),
        segment("198.51.100.0/24", { interface: "c", learning: true, refused: { times: 1, last: minutesAgo(9) } }),
      ],
    },
  });
  const network = await screen.findByRole("region", { name: "192.0.2.128/25" });
  expect(network.textContent).toContain("A device there seems to make up DHCP servers. There was no room for a new one 1,284 times, the last time 4 minutes ago.");
  expect(network.textContent).toContain("a real one can be missing here");
  // Also where none is known yet.
  expect(screen.getByRole("region", { name: "198.51.100.0/24" }).textContent).toContain("There was no room for a new one once, the last time 9 minutes ago.");
  expect(screen.getByRole("region", { name: "192.0.2.0/25" }).textContent).not.toContain("make up");
  expect(screen.getAllByRole("region").map((r) => within(r).queryAllByRole("heading")[0]?.textContent).filter((h) => h?.includes("/2"))).toEqual(["192.0.2.128/25", "198.51.100.0/24", "192.0.2.0/25"]);
});

test("without any network, it says what's missing", async () => {
  renderSettings("/settings/dhcp", { api: { dhcp: async () => [] } });
  await screen.findByRole("heading", { name: "No eye listens to a network yet" });
  expect(screen.getByRole("link", { name: "Go to the ranges" })).toBeTruthy();
});

test("editors have this page and their account", async () => {
  renderSettings("/settings/dhcp", { auth: fakeAuth({ signedIn: { role: "member" } }), api: { allowDhcpServer: () => Promise.reject(new ConnectError("there are 100 servers on this list already", Code.FailedPrecondition)) } });
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "This server belongs here 192.0.2.66" }));
  await screen.findByText(/^There are 100 servers on this list already/);
  expect(screen.queryByRole("link", { name: "Exclusions" })).toBeNull();
});

test("viewers don't have it", async () => {
  const dhcp = vi.fn(async () => []);
  renderSettings("/settings/dhcp", { auth: fakeAuth({ signedIn: { role: "viewer" } }), api: { dhcp } });
  await screen.findByRole("heading", { name: "Only administrators can see this" });
  expect(dhcp).not.toHaveBeenCalled();
});

test("finds the MAC address in a DUID", () => {
  expect(macInDuid("0003000100005e005301")).toBe("00:00:5e:00:53:01");
  expect(macInDuid("000100012a3b4c5d00005e005301")).toBe("00:00:5e:00:53:01");
  for (const other of ["192.0.2.1", "0002000000090cc084d303000912", "0003000600005e005301", "0003000100005e0053", "0004" + "00".repeat(16)]) expect(macInDuid(other)).toBeUndefined();
});
