import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import { pluggedInOf } from "../data/sample/switches";
import type { Attached, Behind, Connected, ConnectedDevice, Location, OwnWifi, SwitchPort } from "../data/network";
import type { TimelineEntry } from "../data/types";
import { renderSearch } from "../testing";
import { groups } from "./Faceplate";

const port = (name: string, more: Partial<SwitchPort> = {}): SwitchPort => {
  const one = { name, description: "", alias: "", physical: true, lag: "", admin: "up", status: "up", bitsPerSecond: 0, tagged: [], untagged: [], roleReason: "", neighbors: [], attached: [], attachedCount: 0, ...more };
  return { ...one, pluggedIn: pluggedInOf(one) };
};

describe("a device that's plugged in", () => {
  test("says on which port, and where it was before", async () => {
    renderSearch("/device/dev_02/network");
    const here = (await screen.findByRole("heading", { name: "Where it's plugged in" })).closest("section")!;
    expect(here.textContent).toMatch(/On port Gi1\/0\/2 of sw-office \(storage rack\), at 1 Gbit\/s, full duplex, in VLAN 10 \(clients\), with 00:00:5e:00:53:02/);
    expect(within(here).getByRole("link", { name: "Gi1/0/2" }).getAttribute("href")).toBe("/?q=switch%3Adev_sw_office+switch.port%3AGi1%2F0%2F2");
    expect(within(here).getByRole("link", { name: "sw-office" }).getAttribute("href")).toBe("/device/dev_sw_office/network");
    expect(within(screen.getByRole("table", { name: "Where it was before" })).getByRole("link", { name: "Gi1/0/40" })).toBeTruthy();
    cleanup();

    const device = await createSampleApi().device("dev_02");
    renderSearch("/device/dev_02/network", { device: async () => ({ ...device, locations: device.locations.map((l) => (l.to ? { ...l, at: { ...l.at, somewhereBehind: true } } : l)) }) });
    expect((await screen.findByRole("table", { name: "Where it was before" })).textContent).toContain("Somewhere behind Gi1/0/40");
  });

  test("says what power it gets there", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    renderSearch("/device/dev_02/network", { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, power: { state: "delivering", class: 3, milliwatts: 6200 } }] }) });
    const here = (await screen.findByRole("heading", { name: "Where it's plugged in" })).closest("section")!;
    expect(here.textContent).toContain(" Gets 6.2 W, class 3.");
  });

  test("says who announces themselves there, and not that a phone is a switch", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const neighbors = [{ protocol: "lldp", name: "desk phone", description: "", capabilities: ["bridge", "telephone"], port: "1", mac: "", ips: [] }];
    renderSearch("/device/dev_02/network", { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, neighbors }] }) });
    await screen.findByText("desk phone");
    expect(screen.getByRole("list", { name: "Who announces themselves there" }).textContent).toBe("desk phone announces itself there over LLDP as a phone, from its port 1");
  });

  test("says what a telephone told the switch over LLDP-MED, and nothing of it if there's none", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const neighbor = { protocol: "lldp", name: "desk", description: "", capabilities: [], port: "", mac: "", ips: [] };
    const med = { maker: "Example", model: "EX 411", hardware: "1", firmware: "5.9.0", software: "5.9.7", serial: "X-77", asset: "A-1" };
    const none = { maker: "", model: "", hardware: "", firmware: "", software: "", serial: "", asset: "" };
    const neighbors = [{ ...neighbor, med }, { ...neighbor, med: { ...none, maker: "Example", model: "Example EX 411", firmware: "5.9.7", software: "5.9.7" } }, { ...neighbor, med: none }, neighbor, { ...neighbor, med: { ...med, itsOwn: true }, known: { id: "d9", name: "desk" } }, { ...neighbor, med: { ...none, maker: "Example", model: "Dock 1" }, known: { id: "d9", name: "desk" } }, { ...neighbor, capabilities: ["bridge"], med: { ...none, phone: true } }];
    renderSearch("/device/dev_02/network", { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, neighbors }] }) });
    const all = within(await screen.findByRole("list", { name: "Who announces themselves there" }));
    const plain = "desk announces itself there over LLDP";
    expect(all.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
      `${plain}. It told the switch: Example EX 411, software 5.9.7, firmware 5.9.0, hardware 1, serial number X-77, asset ID A-1`,
      `${plain}. It told the switch: Example EX 411, software 5.9.7`,
      plain,
      plain,
      `${plain}. It told the switch: hardware 1, asset ID A-1`, // the rest is on its own page
      `${plain}. Something at this port, such as a dock, told the switch: Example Dock 1`,
      `${plain} as a phone`,
    ]);
  });

  test("leads to the one that announces itself, if that's a known device", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const neighbor = { protocol: "lldp", name: "EP-2041", description: "", capabilities: ["telephone"], port: "", mac: "00:00:5e:00:53:09", ips: [], known: { id: "dev 9", name: "reception" } };
    renderSearch("/device/dev_02/network", { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, neighbors: [neighbor, { ...neighbor, name: "reception" }] }] }) });
    const all = within(await screen.findByRole("list", { name: "Who announces themselves there" }));
    expect(all.getAllByRole("link").map((l) => l.getAttribute("href"))).toEqual(["/device/dev%209", "/device/dev%209"]);
    expect(all.getAllByRole("listitem").map((l) => l.textContent)).toEqual(["reception (EP-2041) announces itself there over LLDP as a phone", "reception announces itself there over LLDP as a phone"]);
  });

  test("behind something that's read, it isn't plugged into the switch, and the page says how far that's known", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const behind: Behind = { device: { id: "ap", name: "ap-hall" }, type: "WAP", silent: true, accessPoint: true };
    const show = (path: string, more: Partial<Location> = {}) => renderSearch(`/device/dev_02${path}`, { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, bitsPerSecond: undefined, duplex: undefined, written: undefined, behind, ...more }] }) });
    show("/network");
    const here = (await screen.findByRole("heading", { name: "Where it's connected" })).closest("section")!;
    expect(here.textContent).toMatch(/Connected through ap-hall, which is on port Gi1\/0\/2 of sw-office, in VLAN 10 \(clients\), with 00:00:5e:00:53:02/);
    expect(here.textContent).toMatch(/The switch saw it there \d+ minutes? ago\. ap-hall doesn't tell who's connected to it, so this can be Wi-Fi or a cable\./);
    cleanup();

    show("");
    const overview = (await screen.findByRole("heading", { name: "Connected through" })).closest("section")!;
    expect(within(overview).getByRole("link", { name: "ap-hall" }).getAttribute("href")).toBe("/device/ap");
    expect(overview.textContent).toContain("On sw-office Gi1/0/2, VLAN 10 clients, since");
    expect(overview.textContent).not.toContain("Gbit/s"); // that's how fast the access point's cable is
    cleanup();

    const sure = async (more: Partial<Location>) => {
      show("/network", more);
      const { textContent } = (await screen.findByRole("heading", { name: /^Where it's (connected|plugged in)$/ })).closest("section")!;
      cleanup();
      return textContent;
    };
    const others = [{ id: "b", name: "ap-barn" }, { id: "c", name: "ap-shed" }, { id: "d", name: "ap-loft" }];
    expect(await sure({ behind: { ...behind, silent: false, notRead: true } })).toContain("No eye reads ap-hall, so this can be Wi-Fi or a cable.");
    expect(await sure({ behind: { ...behind, others: others.slice(0, 1) } })).toContain("ap-barn is behind it too, so this one can be connected to either of them, on Wi-Fi or by a cable.");
    expect(await sure({ behind: { ...behind, others } })).toContain("ap-barn and 2 others are behind it too, so this one can be connected to any of them");
    expect(await sure({ behind: { ...behind, accessPoint: false } })).toContain("ap-hall doesn't tell who's connected to it.");
    expect(await sure({ behind: undefined, several: true })).toMatch(/Somewhere behind port Gi1\/0\/2 of sw-office.*Several devices are on that port, so nobody knows which one this is connected through/);
    const { at } = device.locations[0]!;
    expect(await sure({ behind: undefined, at: { ...at, somewhereBehind: true } })).toMatch(/Somewhere behind port Gi1\/0\/2 of sw-office.*A switch or something like it is at the other end of that port, and no eye reads it\./);
    expect(await sure({ behind: undefined, at: { ...at, somewhereBehind: true, crowded: true } })).toContain("Something with many devices is on this port, such as a switch that no eye reads.");
    expect(await sure({ behind: undefined, at: { ...at, somewhereBehind: true, nothingBetween: true } })).toContain("The switch once seen on this port is gone.");
    expect(await sure({ at: { ...at, somewhereBehind: true } })).toContain("ap-hall"); // that says more
    expect(await sure({ behind: undefined, onAccessPoint: true, onRadio: true })).toMatch(/The access point saw it there .* ago\. The access point has it on a radio, so it's on Wi-Fi\./);
    expect(await sure({ behind: undefined, onAccessPoint: true })).toContain("It can be on Wi-Fi or on a cable.");
    expect(await sure({ current: false })).toContain("Last connected through ap-hall");
    // The name of the Wi-Fi is a person's word, or other devices' sign-ins.
    expect(await sure({ vlan: 50, wifiNames: ["Guests"] })).toMatch(/so this can be Wi-Fi or a cable\. Somebody entered Guests as this VLAN's Wi-Fi\./);
    expect(await sure({ vlan: 50, wifiNames: ["Guests", "Lab"] })).toContain("Somebody entered Guests and Lab as this VLAN's Wi-Fi.");
    expect(await sure({ behind: undefined, onAccessPoint: true, onRadio: true, vlan: 50, learnedWifiNames: ["Guests"] })).toContain("so it's on Wi-Fi. Devices in this VLAN sign in to Guests.");
    expect(await sure({ vlan: 50, learnedWifiNames: ["Guests"], wifiNames: ["Guests"] })).toMatch(/Devices in this VLAN sign in to Guests\.$/);
    expect(await sure({ vlan: 50, learnedWifiNames: ["Guests", "Lab"], wifiNames: ["Guests", "Old guests"] })).toContain("Devices in this VLAN sign in to Guests and Lab, and somebody entered Old guests.");
    // An access point that's read says its names itself.
    expect(await sure({ vlan: 50, accessPointWifiNames: ["Home"] })).toContain("The Wi-Fi of ap-hall is Home.");
    expect(await sure({ vlan: 50, accessPointWifiNames: ["Guests", "Home"] })).toContain("The Wi-Fi of ap-hall is Guests or Home.");
    expect(await sure({ vlan: 50, accessPointWifiNames: ["Guests", "Home"], learnedWifiNames: ["Home"] })).toMatch(/cable\. Devices in this VLAN sign in to Home\.$/);
    expect(await sure({ behind: undefined, onAccessPoint: true, onRadio: true, vlan: 50, accessPointWifiNames: ["Home"], learnedWifiNames: ["Guests"] })).toMatch(/so it's on Wi-Fi\. The Wi-Fi there is Home\.$/);
    expect(await sure({ vlan: 50, taughtWifiNames: ["Home"] })).toMatch(/cable\. Access points have Home in this VLAN\.$/);
    expect(await sure({ vlan: 50, learnedWifiNames: ["Guests"], taughtWifiNames: ["Guests", "Home"], wifiNames: ["Old"] })).toContain("Devices in this VLAN sign in to Guests, and access points have Home in this VLAN, and somebody entered Old.");
    // It can have others that it hasn't said. Then nothing is certain, not even on its radio.
    expect(await sure({ vlan: 50, accessPointWifiNames: ["Corp"], moreAccessPointWifiNames: true })).toContain("ap-hall has at least the Wi-Fi Corp.");
    expect(await sure({ behind: undefined, onAccessPoint: true, onRadio: true, vlan: 50, accessPointWifiNames: ["Corp"], moreAccessPointWifiNames: true })).toMatch(/so it's on Wi-Fi\. The access point has at least the Wi-Fi Corp\.$/);
    // On a port with nothing else, there's nothing to doubt.
    expect(await sure({ behind: undefined })).not.toMatch(/Wi-Fi/);
  });

  test("the first page says how it's connected in a few words", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const { at } = device.locations[0]!;
    const behind: Behind = { device: { id: "ap", name: "ap-hall" }, type: "WAP", silent: true, accessPoint: true };
    const now = new Date();
    const below = async (more: Partial<Location>) => {
      renderSearch("/device/dev_02", { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, bitsPerSecond: undefined, duplex: undefined, written: undefined, lastSeen: now, behind, vlan: 50, vlanName: "guests", ...more }] }) });
      const section = (await screen.findByRole("heading", { name: /^(Connected|Plugged)/ })).closest("section")!;
      const lines = [...section.querySelectorAll("p.quiet")].map((p) => p.textContent);
      cleanup();
      return lines;
    };
    const [where] = [expect.stringMatching(/^On sw-office Gi1\/0\/2, VLAN 50 guests, since /)];
    expect(await below({ learnedWifiNames: ["Guests"] })).toEqual([where, "Wi-Fi Guests, or a cable"]);
    expect(await below({})).toEqual([where, "Wi-Fi or a cable"]);
    expect(await below({ learnedWifiNames: ["Guests"], taughtWifiNames: ["Guests", "Home"], wifiNames: ["Old"] })).toEqual([where, "Wi-Fi Guests or Home, or a cable"]);
    expect(await below({ behind: { ...behind, others: [{ id: "b", name: "ap-barn" }] } })).toEqual([where, "Wi-Fi or a cable, through ap-hall or ap-barn"]);
    // Behind a phone there's no Wi-Fi, and behind a port with several devices nobody knows of any.
    expect(await below({ behind: { ...behind, accessPoint: false } })).toEqual([where]);
    expect(await below({ behind: undefined, several: true })).toHaveLength(1);
    expect(await below({ behind: undefined, at: { ...at, somewhereBehind: true }, learnedWifiNames: ["Guests"] })).toEqual([expect.stringContaining("VLAN 50"), "Wi-Fi Guests, or a cable"]);
    expect(await below({ behind: undefined, onAccessPoint: true, onRadio: true, accessPointWifiNames: ["Home"], learnedWifiNames: ["Guests"] })).toEqual([expect.stringContaining("VLAN 50"), "Wi-Fi Home"]);
    expect(await below({ behind: undefined, onAccessPoint: true, onRadio: true })).toEqual([expect.stringContaining("VLAN 50"), "On Wi-Fi"]);
    expect(await below({ behind: undefined, learnedWifiNames: ["Guests"] })).toHaveLength(1);
    // When the switch last saw it there only matters if that's long ago.
    expect(await below({ behind: undefined, lastSeen: new Date(now.getTime() - 3 * 3_600_000) })).toEqual([expect.stringContaining("VLAN 50"), "The switch saw it there 3 hours ago."]);
  });

  test("an access point's own page has the names of its Wi-Fi", async () => {
    const device = await createSampleApi().device("dev_02");
    renderSearch("/device/dev_02", { device: async () => ({ ...device, accessPoint: true, wifiNames: ["Guests", "Home"] }) });
    const wifi = (await screen.findByRole("heading", { name: "Its Wi-Fi" })).closest("section")!;
    expect(wifi.textContent).toBe("Its Wi-FiGuests, Home");
    expect(within(wifi).getByRole("link", { name: "Home" }).getAttribute("href")).toBe("/?q=wifi%3AHome");
    cleanup();
    renderSearch("/device/dev_02", { device: async () => ({ ...device, accessPoint: true, wifiNames: ["Corp"], moreWifiNames: true }) });
    expect((await screen.findByRole("heading", { name: "Its Wi-Fi" })).closest("section")!.textContent).toBe("Its Wi-FiAt least Corp");
  });

  test("a device that has signed in to a Wi-Fi itself is on that one, whatever its VLAN's is called", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const [place] = device.locations;
    const minutes = (n: number) => new Date(Date.now() - n * 60_000);
    const own: OwnWifi = { name: "Staff", since: minutes(3 * 24 * 60), last: minutes(20), still: true, vlan: 50, vlanName: "guests", mac: place!.mac, askedBy: { name: "ap-hall", address: "192.0.2.9", device: { id: "ap", name: "ap-hall" }, accessPoint: true } };
    const behind: Behind = { device: { id: "ap", name: "ap-hall" }, type: "WAP", silent: true, accessPoint: true };
    const show = (path: string, more: Partial<OwnWifi> = {}, there: Partial<Location>[] = [{}]) =>
      renderSearch(`/device/dev_02${path}`, { device: async () => ({ ...device, ownWifi: { ...own, ...more }, locations: there.map((l) => ({ ...place!, behind, vlan: 50, vlanName: "guests", wifiNames: ["Guests"], learnedWifiNames: ["Lab"], ...l })) }) });
    const section = async (name: string) => (await screen.findByRole("heading", { name })).closest("section")!;

    show("");
    const wifi = await section("On the Wi-Fi");
    expect(within(wifi).getByRole("link", { name: "Staff" }).getAttribute("href")).toBe("/?q=wifi%3AStaff");
    expect(wifi.textContent).toMatch(/In VLAN 50 \(guests\)\. Since .+, last signed in 20 minutes ago\.$/); // through what is right below
    expect((await section("Connected through")).textContent).not.toMatch(/VLAN|Guests|Lab|cable/); // it's said once
    cleanup();

    show("/network");
    expect((await section("Where it's connected")).textContent).toMatch(/with [0-9a-f:]+On the Wi-Fi Staff, in VLAN 50 \(guests\)\. Since .+, last signed in 20 minutes ago\./);
    cleanup();

    // Today's Wi-Fi never stands with an old place: another VLAN, the switch doesn't have it there now, or no switch says where it's on it.
    for (const [own, there] of [[{ vlan: 10, vlanName: "staff" }, {}], [{}, { current: false }], [{ vlan: undefined, vlanName: "" }, {}]] as [Partial<OwnWifi>, Partial<Location>][]) {
      show("", own, [there]);
      const on = await section("On the Wi-Fi");
      if (there.current !== false) expect(on.textContent).not.toContain("guests");
      expect(within(on).getByRole("link", { name: "ap-hall" }).getAttribute("href")).toBe("/device/ap");
      expect((await section(there.current === false ? "Last connected through" : "Connected through")).textContent).toContain("VLAN 50");
      cleanup();
      show("/network", own, [there]);
      expect((await section("Where it's connected")).textContent).not.toContain("On the Wi-Fi");
      cleanup();
    }

    // Another network card of the same device can still be anywhere.
    show("", { mac: "02:00:5e:00:53:77" });
    expect((await section("Connected through")).textContent).toContain("Wi-Fi Lab, or a cable");
    cleanup();

    // What was isn't what is.
    show("", { still: false, vlan: undefined, vlanName: "", since: minutes(30) });
    const was = await section("Last on the Wi-Fi");
    expect(was.textContent).toMatch(/Wi-FiStaffSigned in 20 minutes ago through ap-hall\.$/);
    expect((await section("Connected through")).textContent).toContain("Wi-Fi Lab, or a cable");
    cleanup();

    // A switch that has it only somewhere behind a port says less than the access point that it signed in through.
    const { at } = place!;
    for (const there of [{ at: { ...at, somewhereBehind: true } }, { at: { ...at, somewhereBehind: true, crowded: true } }, { several: true }] as Partial<Location>[]) {
      // How the port runs and what's written on it is only there for whoever is plugged in there.
      const only: Partial<Location> = { behind: undefined, bitsPerSecond: undefined, duplex: undefined, written: undefined, power: undefined, ...there };
      show("", {}, [only]);
      const through = await section("Connected through");
      expect(within(through).getByRole("link", { name: "ap-hall" }).getAttribute("href")).toBe("/device/ap");
      expect(through.textContent).toMatch(/ap-hallSomewhere behind sw-office Gi1\/0\/2, since [^.]+$/); // nothing is left open
      expect((await section("On the Wi-Fi")).textContent).toMatch(/last signed in 20 minutes ago\.$/);
      cleanup();
      show("/network", {}, [only]);
      expect((await section("Where it's connected")).textContent).toMatch(/Connected through ap-hall, somewhere behind port Gi1\/0\/2 of sw-office, with/);
      cleanup();

      // Unless that was before, was in another VLAN or on another card, or whoever asked speaks for several or isn't known.
      const { askedBy } = own;
      for (const [own, more] of [[{ still: false }, {}], [{ vlan: 10 }, {}], [{}, { mac: "02:00:5e:00:53:77" }], [{ askedBy: { ...askedBy, accessPoint: false } }, {}], [{ askedBy: { ...askedBy, device: undefined } }, {}]] as [Partial<OwnWifi>, Partial<Location>][]) {
        show("", own, [{ ...only, ...more }]);
        expect(within(await section("Connected somewhere behind")).queryByText("ap-hall")).toBeNull();
        cleanup();
      }
      show("", {}, [{ ...only, current: false }]);
      expect(within(await section("Last connected somewhere behind")).queryByText("ap-hall")).toBeNull();
      cleanup();
    }

    // No switch knows it, and nobody knows who asked, except by name.
    show("", { vlan: undefined, vlanName: "", askedBy: { name: "radius-7", address: "192.0.2.77", accessPoint: false } }, []);
    expect((await section("On the Wi-Fi")).textContent).toMatch(/last signed in 20 minutes ago through radius-7\.$/);
    expect(screen.queryByRole("heading", { name: "Connected through" })).toBeNull();
  });

  test("an access point that isn't in the inventory has no page, but a search finds who's on it", async () => {
    const sample = createSampleApi();
    const device = await sample.device("dev_02");
    const behind = { device: { id: "", name: "ap-loft" }, silent: false, accessPoint: true, notRead: true };
    renderSearch("/device/dev_02", { device: async () => ({ ...device, locations: [{ ...device.locations[0]!, behind }] }) });
    expect((await screen.findByRole("link", { name: "ap-loft" })).getAttribute("href")).toBe("/?q=ap%3Aap-loft");
  });

  test("without a switch that's read, there's no tab for it", async () => {
    const sample = createSampleApi();
    renderSearch("/device/dev_02", { device: async (id) => ({ ...(await sample.device(id)), locations: [] }) });
    await screen.findByRole("heading", { level: 1, name: "tank" });
    expect(screen.queryByRole("link", { name: "Network" })).toBeNull();
  });
});

describe("a switch", () => {
  /** What stands below one of the labels about it. */
  const fact = async (name: string) => (await screen.findByText(name, { selector: "dt" })).nextElementSibling!.textContent;

  test("lists the other ends of its cables, by name and port, also of a switch that nobody reads", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const data = await sample.switchPorts("dev_sw_office");
    const far = { protocol: "lldp", name: "SW_FAR_01.far.example", description: "", capabilities: ["bridge", "router"], port: "Te1/0/5", mac: "00:00:5e:00:53:71", ips: [] };
    const hears = (known?: { id: string; name: string }) => ({
      switchPorts: async () => ({ ...data, ports: data.ports.map((p) => (p.name === "Gi1/0/48" ? { ...p, status: "up", leadsOn: true, neighbors: [{ ...far, known }] } : p)) }),
    });
    renderSearch("/device/dev_sw_office/network", hears());
    const lines = () => within(screen.getByRole("table", { name: "Where its cables lead" })).getAllByRole("row").slice(1).map((r) => [...r.children].map((c) => c.textContent).join(" | "));
    // Nothing is plugged in there, so the list of what is doesn't have it.
    const port = await screen.findByRole("button", { name: /^Gi1\/0\/48, up, leads to SW_FAR_01\.far\.example, which no eye reads$/ });
    expect(lines()).toEqual(expect.arrayContaining(["Gi1/0/48 | SW_FAR_01.far.example not read | Te1/0/5", "Te1/1/1 | sw-warehouse | Te1/1/2"]));
    expect(lines().join()).not.toMatch(/phone-|ap-|eye-office/);
    await user.click(port);
    expect(screen.getByRole("region", { name: "Port Gi1/0/48" }).textContent).toContain("Leads to SW_FAR_01.far.example, which no eye reads.");
    cleanup();

    renderSearch("/device/dev_sw_office/network", hears({ id: "dev_far", name: "far" }));
    const table = within(await screen.findByRole("table", { name: "Where its cables lead" }));
    expect(table.getByRole("link", { name: "SW_FAR_01.far.example" }).getAttribute("href")).toBe("/device/dev_far");
    expect(table.getByRole("link", { name: "sw-warehouse" }).getAttribute("href")).toBe("/device/dev_sw_warehouse/network");
  });

  test("says that what's on a port is only somewhere behind it, if it leads to a switch that nobody reads", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const data = await sample.switchPorts("dev_sw_office");
    const leads = (more: Partial<SwitchPort>, behind = (_: number) => true) => ({
      switchPorts: async () => ({ ...data, ports: data.ports.map((p) => (p.name === "Gi1/0/2" ? { ...p, leadsOn: true, ...more, attached: [...p.attached, ...(more.attached ?? [])].map((a, i) => ({ ...a, somewhereBehind: behind(i) })) } : p)) }),
    });
    renderSearch("/device/dev_sw_office/network", leads({}));
    const button = await screen.findByRole("button", { name: /^Gi1\/0\/2, up, leads to a switch that no eye reads, 1 device/ });
    expect(button.className).toContain("port--leads");
    const row = within(screen.getByRole("table", { name: "What's in each port" })).getByRole("button", { name: "Gi1/0/2" }).closest("tr")!;
    expect(row.textContent).toContain("Behind it tank");
    await user.click(button);
    const details = screen.getByRole("region", { name: "Port Gi1/0/2" });
    expect(details.textContent).toContain("Leads to a switch that no eye reads");
    expect(details.textContent).not.toContain("Devices are plugged in here");
    cleanup();

    renderSearch("/device/dev_sw_office/network", leads({ crowded: true }));
    await user.click(await screen.findByRole("button", { name: /^Gi1\/0\/2, up, something with many devices is on it, 1 device/ }));
    expect(screen.getByRole("region", { name: "Port Gi1/0/2" }).textContent).toContain("Many devices share this port through something that may be a switch.");
    cleanup();

    // One that was plugged in there before stays so, as on its own page.
    const later = { device: { id: "dev_x", name: "laptop-9" }, mac: "00:00:5e:00:53:99", current: true, lastSeen: new Date() };
    renderSearch("/device/dev_sw_office/network", leads({ attached: [later], attachedCount: 2 }, (i) => i > 0));
    await user.click(await screen.findByRole("button", { name: /^Gi1\/0\/2, up, leads to a switch/ }));
    const line = within(screen.getByRole("table", { name: "What's in each port" })).getByRole("button", { name: "Gi1/0/2" }).closest("tr")!;
    expect(line.textContent).toContain("tank and 1 more");
    const table = screen.getByRole("table", { name: "What's on Gi1/0/2" });
    expect(within(table).getAllByRole("rowheader").map((r) => r.textContent)).toEqual(["tank", "laptop-9, somewhere behind it"]);
  });

  test("has the ports red that are red on the map, and says with whom something is new or wrong", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network");
    const tank = await screen.findByRole("button", { name: "Gi1/0/2, up, 1 device, storage rack, 1,240 errors since yesterday, 1,100 from damaged frames, tank: Likely affected" });
    expect(tank.className).toContain("port--bad");
    expect((await screen.findByRole("button", { name: /^Gi1\/0\/3, up/ })).className).not.toContain("port--bad");
    const table = screen.getByRole("table", { name: "What's in each port" });
    const row = within(table).getByRole("button", { name: "Gi1/0/2" }).closest("tr")!;
    expect(row.textContent).toContain("Likely affected");

    // The details are above the table, so the focus goes there, and comes back.
    await user.click(within(row).getByRole("button", { name: "Gi1/0/2" }));
    const details = screen.getByRole("region", { name: "Port Gi1/0/2" });
    expect(document.activeElement).toBe(details);
    expect(details.textContent).toContain("Likely affectedtank");
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(within(row).getByRole("button", { name: "Gi1/0/2" }));
    expect(screen.queryByRole("region", { name: "Port Gi1/0/2" })).toBeNull();
  });

  test("says so if nobody could look what's new or wrong", async () => {
    renderSearch("/device/dev_sw_office/network", { search: () => Promise.reject(new Error("no")) });
    expect(await screen.findByText(/^What's new or wrong isn't marked, because the search doesn't answer/)).toBeTruthy();
  });

  test("has a button for each port, which says how it is and shows what's on it", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network");
    const button = await screen.findByRole("button", { name: /^Gi1\/0\/2, up, 1 device, storage rack/ });
    expect(screen.getByRole("button", { name: "Te1/1/1, up, leads to sw-warehouse" })).toBeTruthy();
    expect(screen.getAllByRole("button", { name: /, switched off/ }).length).toBeGreaterThan(0);

    await user.click(button);
    const details = screen.getByRole("region", { name: "Port Gi1/0/2" });
    expect(details.textContent).toContain("Up, at 1 Gbit/s, full duplex");
    expect(details.textContent).toContain("10 (clients)");
    expect(within(details).getByRole("link", { name: "tank" }).getAttribute("href")).toBe("/device/dev_02");
    await user.click(button);
    expect(screen.queryByRole("region", { name: "Port Gi1/0/2" })).toBeNull();
  });

  test("says how many errors a port had, what power somebody gets there, and what the switch gives", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const front = await sample.switchPorts("dev_sw_office");
    const ports = [
      port("Gi1", { errors: { count: 1240, damaged: 1100 }, power: { state: "delivering", class: 3, milliwatts: 6200 } }),
      port("Gi2", { errors: { count: 0, damaged: 0 }, power: { state: "searching" } }),
      port("Gi3"),
    ];
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, ports, powerUnits: [{ unit: 1, used: 210, capacity: 740 }] }) });
    expect(await fact("Power given")).toBe("210 of 740 W");
    const facts = async (name: string, button: string) => {
      await user.click(screen.getByRole("button", { name: button }));
      return screen.getByRole("region", { name: `Port ${name}` }).textContent;
    };
    const first = await facts("Gi1", "Gi1, up, 1,240 errors since yesterday, 1,100 from damaged frames");
    expect(first).toContain("1,240 errors since yesterday, 1,100 from damaged frames");
    expect(first).toContain("Gets 6.2 W, class 3");
    const second = await facts("Gi2", "Gi2, up");
    expect(second).toContain("None since yesterday");
    expect(second).not.toContain("Power");
    expect(await facts("Gi3", "Gi3, up")).not.toContain("Errors"); // nobody knows
  });

  test("names who's plugged in, and leads to the others if there are many on one port", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network");
    const table = await screen.findByRole("table", { name: "What's in each port" });
    await within(table).findAllByText("Likely affected");
    const rows = within(table).getAllByRole("row").slice(1).map((r) => [within(r).getByRole("button").textContent!.replace(/^\d+/, ""), ...[...r.children].slice(1).map((c) => c.textContent)]);
    // Those with something new or wrong come first, and the others in the order of the switch.
    expect(rows[0]).toEqual(["Gi1/0/2", "storage rack", "Up, 1,240 errors", "1 Gbit/s full", "10", "tankLikely affected"]);
    const bad = rows.map((row) => /Likely affected|New in 24 hours/.test(row[5]!));
    expect(bad.lastIndexOf(true)).toBe(bad.filter(Boolean).length - 1);
    expect(rows.slice(bad.indexOf(false)).slice(0, 4).map(([port]) => port)).toEqual(["Gi1/0/1", "Gi1/0/3", "Gi1/0/4", "Gi1/0/5"]);
    // An access point, with the phones that go through it.
    const [lobby, , , , vlans, who] = rows.find((row) => row[5]!.startsWith("ap-lobby"))!;
    expect(vlans).toBe("10, tagged 50");
    const count = Number(/^ap-lobby, behind it .+ and (\d+) moreNew in 24 hours/.exec(who!)![1]) + 2;
    expect(count).toBeGreaterThan(4);
    const more = within(table).getByRole("link", { name: `${count - 2} more on ${lobby}` });
    const query = new URL(more.getAttribute("href")!, "http://x").searchParams.get("q")!;
    expect(query).toBe(`switch:dev_sw_office switch.port:${lobby}`);
    // The phones are visitors. A search leaves those out, says so, and shows them if it's asked to.
    expect((await createSampleApi().count({ query: `${query} visitor:true,false`, facets: [] })).devices).toBe(count);
    // An uplink has everybody behind it, which says nothing about it. So it's the switch there.
    expect(rows.find(([port]) => port === "Te1/1/1")!.slice(2)).toEqual(["Up", "10 Gbit/s", "10, tagged 30", "sw-warehouse"]);

    await user.click(within(table).getByRole("button", { name: lobby }));
    expect(within(screen.getByRole("region", { name: `Port ${lobby}` })).getAllByRole("row")).toHaveLength(count + 1);
  });

  test("a device in several VLANs has its name there once, and unknown hardware its address", async () => {
    const on = (id: string, mac: string, vlan: number, current = true) => ({ device: { id, name: id && `<i>${id}</i>` }, mac, vlan, current, lastSeen: new Date() });
    const sample = createSampleApi();
    const front = await sample.switchPorts("dev_sw_office");
    const attached = [on("dev_7", "00:00:5e:00:53:07", 10), on("dev_7", "00:00:5e:00:53:07", 20), on("", "00:00:5e:00:53:08", 10), on("dev_9", "00:00:5e:00:53:09", 10, false)];
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, ports: [port("Gi1", { attached, attachedCount: 2 })] }) });
    const table = await screen.findByRole("table", { name: "What's in each port" });
    expect(within(table).getAllByRole("row")[1]!.textContent).toMatch(/<i>dev_7<\/i> and 1 more$/);
    expect(table.querySelector("i")).toBeNull();
  });

  test("a port with an access point names that first, and then who's behind it", async () => {
    const front = await createSampleApi().switchPorts("dev_sw_office");
    const on = (id: string, mac: string) => ({ device: { id, name: id }, mac, vlan: 10, current: true, lastSeen: new Date() });
    const hall = { protocol: "lldp", name: "Hall", description: "", capabilities: ["bridge", "wlan_access_point"], port: "eth0", mac: "00:00:5e:00:53:01", ips: [], known: { id: "ap", name: "ap-hall" } };
    const phones = [on("phone", "00:00:5e:00:53:02"), on("tablet", "00:00:5e:00:53:03")];
    const far = { ...hall, name: "sw-far", capabilities: ["bridge"], known: undefined, device: { device: { id: "far", name: "sw-far" }, port: "24" } };
    const ports = [
      port("Gi1", { neighbors: [hall], attached: phones, attachedCount: 2 }),
      port("Gi2", { neighbors: [hall], attached: [...phones, on("ap", hall.mac)], attachedCount: 3 }),
      port("Gi3", { neighbors: [far], role: "uplink", attached: [...phones, on("far", hall.mac)], attachedCount: 3 }),
    ];
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, ports }) });
    const table = await screen.findByRole("table", { name: "What's in each port" });
    expect(within(table).getAllByRole("row").slice(1).map((r) => r.children[5]!.textContent)).toEqual(["ap-hall, behind it phone and 1 more", "ap-hall, behind it phone and 1 more", "sw-far"]);
  });

  test("an open port says what each of its devices is and whose", async () => {
    const user = userEvent.setup();
    const front = await createSampleApi().switchPorts("dev_sw_office");
    const on = (id: string, mac: string, about?: Attached["about"]) => ({ device: { id, name: id }, about, mac, vlan: 10, current: true, lastSeen: new Date() });
    const ports = [
      port("Gi1", { attached: [on("ap", "00:00:5e:00:53:01", { type: "WAP", maker: "Northgate", person: "" }), on("ws", "00:00:5e:00:53:02", { type: "computer", maker: "", person: "EXAMPLE\\lee" })], attachedCount: 2 }),
      port("Gi2", { attached: [on("box", "00:00:5e:00:53:03")], attachedCount: 1 }),
    ];
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, ports }) });
    const table = async (name: string) => {
      await user.click(await screen.findByRole("button", { name: new RegExp(`^${name}, up`) }));
      return within(screen.getByRole("table", { name: `What's on ${name}` })).getAllByRole("row").map((r) => [...r.children].slice(0, -1).map((c) => c.textContent));
    };
    expect(await table("Gi1")).toEqual([
      ["Device", "What it is", "Person", "MAC address", "VLAN"],
      ["ap", "Access point, Northgate", "", "00:00:5e:00:53:01", "10"],
      ["ws", "Computer", "EXAMPLE\\lee", "00:00:5e:00:53:02", "10"],
    ]);
    expect((await table("Gi2"))[0]).toEqual(["Device", "MAC address", "VLAN"]);
  });

  test("says of each port who's there, who was, or where it leads", async () => {
    const front = await createSampleApi().switchPorts("dev_sw_office");
    const on = (id: string, mac: string, more = {}) => ({ device: { id, name: id }, mac, current: true, lastSeen: new Date(Date.now() - 3 * 86_400_000), ...more });
    const says = (name: string, capabilities: string[] = []) => ({ protocol: "lldp", name, description: "", capabilities, port: "", mac: "", ips: [] });
    const ports = [
      port("Gi1", { attached: [on("", "00:00:5e:00:53:08")], attachedCount: 1 }),
      port("Gi2", { status: "down", attached: [on("dev_9", "00:00:5e:00:53:09", { current: false })] }),
      port("Gi3", { neighbors: [says("hall", ["telephone"])] }),
      port("Gi4", { lag: "lag1" }),
      port("Gi5", { leadsOn: true, neighbors: [says("sw-attic", ["bridge"])], attached: [on("dev_3", "00:00:5e:00:53:03", { somewhereBehind: true })], attachedCount: 3 }),
      port("Gi6", { role: "uplink", attached: [on("dev_4", "00:00:5e:00:53:04")], attachedCount: 1 }),
      port("Gi7", { admin: "down", status: "down", alias: "not patched", bitsPerSecond: 1e9 }),
      port("Gi8", { errors: { count: 7, damaged: 0 } }),
      port("lag1", { physical: false, attached: [on("dev_5", "00:00:5e:00:53:05")], attachedCount: 1 }),
      port("Vlan10", { physical: false }),
    ];
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, ports }) });
    const table = await screen.findByRole("table", { name: "What's in each port" });
    const rows = within(table).getAllByRole("row").slice(1).map((r) => [within(r).getByRole("button").textContent!.replace(/^\d+/, ""), ...[1, 2, 3, 5].map((i) => r.children[i]!.textContent)]);
    expect(rows).toEqual([
      ["Gi8", "", "Up, 7 errors", "", ""],
      ["Gi1", "", "Up", "", "00:00:5e:00:53:08"],
      ["Gi2", "", "Down", "", "Last dev_9 3 days ago"],
      ["Gi3", "", "Up", "", "hall"],
      ["Gi4", "", "Up", "", "Part of lag1"],
      ["Gi5", "", "Up", "", "sw-attic, behind it dev_3 and 2 more"],
      ["Gi6", "", "Up", "", "Another switch"],
      ["Gi7", "not patched", "Switched off", "", ""],
      ["lag1", "", "Up", "", "dev_5"],
    ]);
  });

  test("an uplink says where it leads, and why", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network");
    await user.click(await screen.findByRole("button", { name: /^Te1\/1\/1, / }));
    const details = screen.getByRole("region", { name: "Port Te1/1/1" });
    expect(details.textContent).toContain("Leads to sw-warehouse, going by what the switches announce.");
    expect(details.textContent).toContain("sw-warehouse announces itself there over LLDP as a switch, from its port Te1/1/2");
    expect(within(details).getByRole("link", { name: "Set it by hand" }).getAttribute("href")).toMatch(/^\/settings\/switches\/edit\/dev_sw_\w+\?port=/);
  });

  test("only an administrator can set a port by hand", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network", {}, fakeAuth({ signedIn: { role: "member" } }));
    await user.click(await screen.findByRole("button", { name: /^Te1\/1\/1, / }));
    expect(screen.queryByRole("link", { name: "Set it by hand" })).toBeNull();
  });

  test("shows spanning tree root, blocked ports, and unknown multi-tree state", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network");
    expect(await fact("Spanning tree")).toBe("Root, changed 4 days ago");
    const blocked = await screen.findByRole("button", { name: /^Gi1\/0\/46, .*blocked by spanning tree/ });
    expect(blocked.className).toContain("port--blocked");
    expect(blocked.className).not.toContain("port--bad");
    await user.click(blocked);
    const details = screen.getByRole("region", { name: "Port Gi1/0/46" });
    expect(details.textContent).toContain("Blocked by spanning tree: a second way to sw-lab");
    cleanup();

    renderSearch("/device/dev_sw_warehouse/network");
    expect(await fact("Spanning tree")).toBe("root sw-office through Te1/1/2, changed 4 days ago");
    expect(screen.getAllByRole("link", { name: "sw-office" })[0]!.getAttribute("href")).toBe("/device/dev_sw_office/network");
    const rootPort = await screen.findByRole("button", { name: /^Te1\/1\/2, .*root port/ });
    await user.click(rootPort);
    expect(screen.getByRole("region", { name: "Port Te1/1/2" }).textContent).toContain("Forwarding, root port");
    cleanup();

    const sample = createSampleApi();
    const front = await sample.switchPorts("dev_sw_office");
    renderSearch("/device/dev_sw_office/network", {
      switchPorts: async () => ({
        ...front,
        spanningTree: { isRoot: false, rootMac: "02:00:5e:00:01:01", rootPort: "Gi1", multipleTrees: true, readAt: new Date(Date.now() - 40 * 60_000) },
        ports: [port("Gi1", { spanningTree: { state: "unknown", rootPort: false } })],
      }),
    });
    expect(await fact("Spanning tree")).toBe("Several, root 02:00:5e:00:01:01 through Gi1, as of 40 minutes ago");
    await user.click(await screen.findByRole("button", { name: /^Gi1, .*spanning tree state not known/ }));
    const unknownDetails = screen.getByRole("region", { name: "Port Gi1" });
    expect(unknownDetails.textContent).toContain("Not known (several spanning trees)");
    expect(unknownDetails.textContent).not.toContain("Forwarding");
  });

  test("is only called the root of one tree if it has several", async () => {
    const front = await createSampleApi().switchPorts("dev_sw_office");
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, spanningTree: { ...front.spanningTree!, isRoot: true, multipleTrees: true } }) });
    expect(await fact("Spanning tree")).toBe("Root of one of several, changed 4 days ago");
  });

  test("its VLANs come with its addresses in them, and those without one when somebody asks", async () => {
    const user = userEvent.setup();
    const front = await createSampleApi().switchPorts("dev_sw_office");
    const vlans = Array.from({ length: 40 }, (_, i) => ({ id: i + 1, name: i === 6 ? "" : `floor ${i + 1}`, addresses: [] as { address: string; down: boolean }[] }));
    vlans[4]!.addresses = [{ address: "203.0.113.1/25", down: true }];
    vlans.push({ id: 4001, name: "xlink", addresses: [{ address: "198.51.100.18/29", down: false }] });
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, vlans }) });
    const list = async () => within((await screen.findByRole("heading", { name: "Its VLANs" })).parentElement!).getAllByRole("listitem").map((x) => [...x.children].slice(0, -1).map((c) => c.textContent)); // the last one asks what if it's off
    expect(await list()).toEqual([["5", "floor 5", "203.0.113.1/25 down"], ["4001", "xlink", "198.51.100.18/29"]]);
    expect(screen.getByRole("button", { name: "What if VLAN 4001 is off?" }).textContent).toBe("What if VLAN 4001 is off?");
    await user.click(screen.getByRole("button", { name: "Show all 41 VLANs" }));
    expect(await list()).toHaveLength(41);
    expect((await list())[6]).toEqual(["7", "No name"]);
    expect(screen.queryByRole("button", { name: /Show all .* VLANs/ })).toBeNull();
    // A core has an address in nearly all of them.
    cleanup();
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, vlans: vlans.map((v) => ({ ...v, addresses: [{ address: `10.0.${v.id % 256}.1/24`, down: false }] })) }) });
    expect((await list()).map(([id]) => id)).toEqual(["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"]);
    await user.click(screen.getByRole("button", { name: "Show all 41 VLANs" }));
    expect(await list()).toHaveLength(41);
    // Nobody has to ask for the last few, and a name that only says the number again stays, since it's what the switch has.
    cleanup();
    renderSearch("/device/dev_sw_office/network", { switchPorts: async () => ({ ...front, vlans: vlans.slice(0, 13) }) });
    expect(await list()).toHaveLength(13);
  });

  test("what it says about itself is only text", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const evil = "<img src=x onerror=alert(1)>\u202e";
    const ports = async (id: string) => ({
      ...(await sample.switchPorts(id)),
      description: evil,
      contact: evil,
      vlans: [{ id: 5, name: evil, addresses: [{ address: evil, down: false }] }],
      ports: [port("<b>1</b>", { alias: evil, untagged: [5], neighbors: [{ protocol: "lldp", name: evil, description: evil, capabilities: [evil], port: evil, mac: "", ips: [] }] })],
    });
    renderSearch("/device/dev_sw_office/network", { switchPorts: ports });
    await user.click(await screen.findByRole("button", { name: /^<b>1<\/b>, up/ }));
    expect(document.querySelector("main img, main b")).toBeNull();
    expect(document.body.innerHTML).not.toContain("\u202e");
  });
});

describe("addresses that wait for a router", () => {
  const router = { id: "dev_sw_office", name: "<b>gw</b>" };
  const address = (ip: string, routers = [router]) => ({ ip, space: { id: "a", name: "main" }, since: new Date(Date.now() - 3 * 3_600_000), until: new Date(2030, 0, 5, 12), routers });

  test("are listed when somebody asks, with what they wait for", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network", {
      waiting: async ({ deviceId }) => ({ total: 1002, ranges: [], routers: [{ router, switchId: "s", count: 1002, lastRead: new Date(Date.now() - 4 * 3_600_000) }], addresses: deviceId === "dev_sw_office" ? [address("192.0.2.77"), address("192.0.2.78", [])] : [] }),
    });
    await user.click(await screen.findByText("1,002 addresses are waiting for this router"));
    const rows = within(await screen.findByRole("table", { name: "Addresses that are waiting" })).getAllByRole("row").slice(1);
    expect(rows[0]!.textContent).toMatch(/^192\.0\.2\.77<b>gw<\/b>3 hours agoJanuary 5, 2030/);
    expect(rows[1]!.textContent).toContain("Nothing any more");
    expect(screen.getByText(/Only the router knows who/).textContent).toContain("<b>gw</b> was last read 4 hours ago.");
    expect(screen.getByText("And 1,000 more.")).toBeTruthy();
    expect(document.querySelector("main b")).toBeNull();
  });

  test("don't each repeat the router if it's the same one for all", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network", {
      waiting: async () => ({ total: 2, ranges: [], routers: [{ router, switchId: "s", count: 2 }], addresses: [address("192.0.2.77"), address("192.0.2.78")] }),
    });
    await user.click(await screen.findByText("2 addresses are waiting for this router"));
    const table = await screen.findByRole("table", { name: "Addresses that are waiting" });
    expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Address", "Since", "A device anyway on"]);
    expect(screen.getByText(/Only the router knows who/).textContent).toContain("<b>gw</b> has never been read.");
  });

  test("that no router knows are only waiting for time to pass", async () => {
    const user = userEvent.setup();
    renderSearch("/device/dev_sw_office/network", { waiting: async () => ({ total: 1, ranges: [], routers: [], addresses: [address("192.0.2.77", [])] }) });
    await user.click(await screen.findByText("1 address is waiting for this router"));
    await screen.findByText("No router that has been read since knows who's at this address.");
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual(expect.arrayContaining(["Address", "Since", "A device anyway on"]));
    expect(screen.queryByRole("columnheader", { name: "Waiting for" })).toBeNull();
  });

  test("aren't mentioned if there are none", async () => {
    renderSearch("/device/dev_sw_office/network", { waiting: async () => ({ total: 0, ranges: [], routers: [], addresses: [] }) });
    await screen.findByRole("heading", { name: "Its ports" });
    expect(screen.queryByText(/waiting for/)).toBeNull();
  });
});

test("the timeline says how a device moved", async () => {
  const [a, b] = ["sw-1", "sw-2"].map((name, i) => ({ device: { id: `d${i}`, name }, port: `Gi${i}` })) as [{ device: { id: string; name: string }; port: string }, { device: { id: string; name: string }; port: string }];
  const at = new Date();
  const entries: TimelineEntry[] = [
    { at, kind: "moved", move: { from: a, fromVlan: 1, to: b, toVlan: 30, roamed: false } },
    { at, kind: "moved", move: { from: a, to: b, roamed: true } },
    { at, kind: "moved", move: { to: b, roamed: false } },
    { at, kind: "vlan_changed", move: { from: b, fromVlan: 1, to: b, toVlan: 30, roamed: false } },
    { at, kind: "vlan_changed", move: { from: b, fromVlan: 1, to: { ...b, somewhereBehind: true }, toVlan: 30, roamed: false } },
    { at, kind: "new_on_port", move: { to: b, toVlan: 30, roamed: false } },
  ];
  renderSearch("/device/dev_02/timeline", { timeline: async () => ({ entries }) });
  await screen.findAllByText(/Moved from/);
  expect([...document.querySelectorAll(".timeline__what")].map((s) => s.textContent)).toEqual([
    "Moved from Gi0 of sw-1 to Gi1 of sw-2, in VLAN 30",
    "Moved from Gi0 of sw-1 to Gi1 of sw-2, most likely from one access point to another",
    "Was plugged into Gi1 of sw-2",
    "Changed from VLAN 1 to VLAN 30 on Gi1 of sw-2",
    "Changed from VLAN 1 to VLAN 30 somewhere behind Gi1 of sw-2",
    "Showed up for the first time on Gi1 of sw-2, in VLAN 30",
  ]);
});

test("ports go together by the start of their names", () => {
  expect(groups(["Gi1/0/1", "Gi1/0/2", "Gi2/0/1", "mgmt"].map((n) => port(n))).map(([prefix, ports]) => [prefix, ports.length])).toEqual([["Gi1/0/", 2], ["Gi2/0/", 1], ["", 1]]);
});

describe("an access point", () => {
  const minutes = (n: number) => new Date(Date.now() - n * 60_000);
  const at = { device: { id: "sw", name: "sw-1" }, port: "0/2" };
  const one = (name: string, more: Partial<ConnectedDevice> = {}): ConnectedDevice => ({ device: { id: name, name }, mac: "02:00:5e:00:53:01", vlan: 50, vlanName: "guests", at, onRadio: false, since: minutes(70), lastSeen: minutes(3), ...more });
  const show = async (path: string, more: Partial<Connected>, locations: Location[] = []) => {
    const device = await createSampleApi().device("dev_02");
    const connected: Connected = { places: [{ at, read: minutes(3), own: false, others: [] }], now: [], nowCount: 0, lately: [], latelyCount: 0, ...more };
    return renderSearch(`/device/dev_02${path}`, { device: async () => ({ ...device, accessPoint: true, locations }), connected: async () => connected });
  };

  test("its first page says where it's plugged in, and shows no front for its one socket", async () => {
    const device = await createSampleApi().device("dev_02");
    const front = await createSampleApi().switchPorts("dev_sw_office");
    const connected: Connected = { places: [{ at, read: minutes(3), own: false, others: [] }], now: [], nowCount: 4, lately: [], latelyCount: 0 };
    const show = (locations: Location[]) => renderSearch("/device/dev_02", {
      device: async () => ({ ...device, accessPoint: true, polled: true, locations }), connected: async () => connected,
      switchPorts: async () => ({ ...front, started: minutes(3 * 24 * 60), ports: [port("eth0")] }),
    });
    const section = async () => (await screen.findByRole("heading", { name: "Connected through it" })).closest("section")!.textContent;
    show([]);
    expect(await section()).toBe("Connected through it4 devicesOn port 0/2 of sw-1, read 3 minutes ago");
    expect((await screen.findByText("Started")).nextElementSibling!.textContent).toBe("3 days ago");
    expect(screen.queryByText(/ in use$/)).toBeNull();
    cleanup();
    show(device.locations);
    expect(await section()).toBe("Connected through it4 devicesRead 3 minutes ago");
    await screen.findByRole("heading", { name: "Plugged in at" });
  });

  test("lists who's connected through it, and who was, with where they went", async () => {
    await show("/network", {
      now: [one("phone"), one("", { device: { id: "", name: "" }, mac: "02:00:5e:00:53:02", vlan: undefined, vlanName: "" })], nowCount: 2,
      lately: [
        one("tablet", { mac: "02:00:5e:00:53:03", lastSeen: minutes(120), nowAt: { ...at, port: "0/5" }, nowBehind: { device: { id: "east", name: "ap-east" }, silent: true, accessPoint: true } }),
        one("laptop", { mac: "02:00:5e:00:53:04", lastSeen: minutes(180), nowAt: { ...at, port: "0/7" } }), one("watch", { mac: "02:00:5e:00:53:05", lastSeen: minutes(200) }),
      ], latelyCount: 3,
    });
    const now = (await screen.findByRole("heading", { name: "2 devices connected through it" })).closest("section")!;
    expect(now.textContent).toMatch(/On port 0\/2 of sw-1, read 3 minutes ago\./);
    const [, phone, unknown] = within(now).getAllByRole("row");
    expect(phone!.textContent).toMatch(/^phone50 guests02:00:5e:00:53:01/);
    expect(unknown!.textContent).toMatch(/^Not in the inventory yetNot known02:00:5e:00:53:02/);
    const lately = screen.getByRole("table", { name: "Connected through it in the last 7 days" });
    expect(within(lately).getAllByRole("row").slice(1).map((r) => r.lastChild!.textContent)).toEqual(["Through ap-east", "On 0/7 of sw-1", "On no port that anybody reads"]);
    expect(screen.queryByText(/aren't listed/)).toBeNull();
  });

  test("says what each of them is and whose, if that's known of any", async () => {
    const evil = "Evil\u202egnp";
    await show("/network", {
      now: [
        one("phone", { about: { type: "phone", maker: "Meridian", person: "EXAMPLE\\sam", personFullName: "Sam Rivers" } }),
        one("laptop", { mac: "02:00:5e:00:53:02", about: { type: "", maker: evil, makerProbable: true, person: "" } }),
        one("", { mac: "02:00:5e:00:53:03", device: { id: "", name: "" } }),
      ], nowCount: 3,
      lately: [one("tablet", { mac: "02:00:5e:00:53:04", about: { type: "", maker: "", person: "" } })], latelyCount: 1,
    });
    const now = await screen.findByRole("table", { name: "Connected through it now" });
    expect(within(now).getAllByRole("columnheader").map((th) => th.textContent)).toEqual(["Device", "What it is", "Person", "MAC address", "Since"]);
    const rows = within(now).getAllByRole("row").slice(1).map((r) => [...r.children].slice(0, 3).map((c) => c.textContent));
    expect(rows).toEqual([["phone", "Mobile phone, Meridian", "Sam Rivers"], ["laptop", "Probably Evil\\u202egnp", ""], ["Not in the inventory yet", "", ""]]);
    const sam = within(now).getByRole("link", { name: "Sam Rivers" });
    expect([sam.getAttribute("href"), sam.title]).toEqual(["/person?name=EXAMPLE%5Csam", "EXAMPLE\\sam"]);
    // Nobody knows anything of the other one, so there's no column for that.
    const lately = screen.getByRole("table", { name: "Connected through it in the last 7 days" });
    expect(within(lately).getAllByRole("columnheader").map((th) => th.textContent)).toEqual(["Device", "MAC address", "Last there", "Now"]);
  });

  test("says the VLAN once if all of them are in the same one", async () => {
    const guests = [one("phone"), one("tablet", { mac: "02:00:5e:00:53:02" })];
    await show("/network", { now: guests, nowCount: 2 });
    const now = (await screen.findByRole("heading", { name: "2 devices connected through it" })).closest("section")!;
    expect(within(now).getAllByRole("columnheader").map((th) => th.textContent)).toEqual(["Device", "MAC address", "Since"]);
    expect(now.textContent).toContain("All in VLAN 50 guests.");
    expect(within(now).getByRole("link", { name: "50" }).getAttribute("href")).toBe("/?q=vlan%3A50");
    cleanup();

    // Nobody knows that of those that aren't listed.
    await show("/network", { now: guests, nowCount: 700 });
    const some = (await screen.findByRole("heading", { name: "700 devices connected through it" })).closest("section")!;
    expect(within(some).getAllByRole("columnheader").map((th) => th.textContent)).toContain("VLAN");
    expect(some.textContent).not.toContain("All in VLAN");
  });

  test("says how many aren't listed, and finds them", async () => {
    await show("/network", { now: [one("phone")], nowCount: 501 });
    expect((await screen.findByText(/500 more aren't listed/)).textContent).toContain("Find all of them");
    expect(screen.getByRole("link", { name: "Find all of them" }).getAttribute("href")).toBe("/?q=switch%3Asw+switch.port%3A0%2F2");
  });

  test("has them in its own table, or others behind it", async () => {
    await show("/network", { places: [{ at, read: minutes(1), own: true, others: [] }], now: [one("phone", { onRadio: true })], nowCount: 1 });
    const now = (await screen.findByRole("heading", { name: "1 device connected through it" })).closest("section")!;
    expect(now.textContent).toContain("The access point has them in its own table, read 1 minute ago.");
    expect(now.textContent).toContain(", on Wi-Fi");
    cleanup();
    await show("/network", { places: [{ at, read: minutes(1), own: false, others: [{ id: "b", name: "ap-barn" }] }], now: [one("phone")], nowCount: 1 });
    expect((await screen.findByText(/^On port/)).textContent).toContain("ap-barn is on that port too, so some of these can be connected to that one.");
    cleanup();
    await show("/network", { now: [one("phone", { wifiNames: ["Guests", "Lab"] }), one("desk", { vlan: 10, wifiNames: ["Staff"] }), one("printer", { vlan: 7 })], nowCount: 3 });
    expect((await screen.findByText(/^On port/)).textContent).toMatch(/The Wi-Fi is Guests in VLAN 50, Lab in VLAN 50, Staff in VLAN 10\.$/);
    cleanup();

    await show("/network", { now: [one("phone", { learnedWifiNames: ["Guests"], wifiNames: ["Guests", "Lab"] }), one("desk", { vlan: 10, learnedWifiNames: ["Guests"] })], nowCount: 2 });
    const learned = (await screen.findByRole("heading", { name: "2 devices connected through it" })).closest("section")!;
    expect(learned.textContent).toContain("The Wi-Fi is Guests in VLAN 10 and 50, Lab in VLAN 50.");
  });

  test("says that nobody knows, if no switch hears it or it's behind another one", async () => {
    await show("/network", { places: [] });
    await screen.findByRole("heading", { name: "Nobody knows who's connected through it" });
    cleanup();
    await show("", { places: [] });
    expect((await screen.findByRole("heading", { name: "Connected through it" })).closest("section")!.textContent).toBe("Connected through itNobody knowsNo switch that's read hears it");
    cleanup();
    const { locations } = await createSampleApi().device("dev_02");
    await show("/network", { places: [] }, [{ ...locations[0]!, behind: { device: { id: "ap", name: "ap-hall" }, silent: true, accessPoint: true } }]);
    expect((await screen.findByRole("heading", { name: "Its devices show up on another access point" })).closest("section")!.textContent).toContain("connected through ap-hall");
  });

  test("says in short how many there are, on its first page", async () => {
    await show("", { now: [one("phone")], nowCount: 1, latelyCount: 4 });
    const short = (await screen.findByRole("heading", { name: "Connected through it" })).closest("section")!;
    expect(short.textContent).toBe("Connected through it1 deviceOn port 0/2 of sw-1, read 3 minutes ago, and 4 more devices in the last 7 days");
    expect(within(short).getByRole("link", { name: "1 device" }).getAttribute("href")).toBe("/device/dev_02/network");
  });

  test("the sample's have the devices that roam", async () => {
    const sample = createSampleApi();
    const [lobby, east] = await Promise.all(["ap-lobby", "ap-east"].map(async (name) => (await sample.search({ query: `hostname:${name}`, page: 1, pageSize: 1, facets: [] })).hits[0]!));
    expect(await sample.connected(lobby!.id)).toMatchObject({ nowCount: 13 });
    expect((await sample.connected(east!.id)).lately[0]!.nowBehind!.device.name).toBe("ap-lobby");
    expect((await sample.count({ query: "ap:ap-lobby visitor:true,false", facets: [{ filter: "ap", size: 5 }] })).facets[0]!.buckets).toEqual([{ value: "ap-lobby", devices: 13 }]);
  });
});
