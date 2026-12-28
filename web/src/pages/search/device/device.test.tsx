import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Device, Service, TimelineEntry, Together } from "../data/types";
import { openService, renderSearch, strayImages } from "../testing";
import { unsure } from "./KindOfDevice";

const tank = "/device/dev_02";
const hostile = "/device/dev_13";

test("the first tab has every address with its history, and who reported it", async () => {
  renderSearch(tank);
  await screen.findByRole("heading", { level: 1, name: "tank" });
  const addresses = screen.getByRole("table", { name: "Addresses" });
  const rows = within(addresses).getAllByRole("row").slice(1);
  expect(rows.map((r) => within(r).getByRole("rowheader").textContent)).toEqual(["192.0.2.10", "2001:db8:10::a", "192.0.2.48"]);
  expect(rows[0]!.textContent).toContain("Since ");
  expect(rows[0]!.textContent).toContain("eye-office by ARP sweep");
  expect(rows[2]!.textContent).toMatch(/ to /);
  expect(within(screen.getByRole("table", { name: "Names" })).getByText("tank.local")).toBeTruthy();
});

test("the port description and each address have their own keyboard stops, with history next to its address", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  const description = await screen.findByRole("link", { name: "storage rack" });
  expect(description.closest(".overview__description")?.textContent).toBe("storage rack");
  expect(description.getAttribute("href")).toBe(`/?${new URLSearchParams({ q: 'port.description:"storage rack"' })}`);
  const plug = within(description.closest("section")!);
  plug.getByRole("link", { name: "sw-office" }).focus();
  await user.tab();
  expect(document.activeElement).toBe(description);
  await user.tab();
  expect(document.activeElement).toBe(plug.getByRole("link", { name: "10" }));
  await user.tab({ shift: true });
  expect(document.activeElement).toBe(description);

  const addresses = screen.getByText("Addresses", { selector: "dt" }).nextElementSibling!;
  const links = [...addresses.querySelectorAll<HTMLElement>(".facts__address")].flatMap((row) => within(row).getAllByRole("link"));
  expect(links.map((a) => a.getAttribute("href"))).toEqual(["192.0.2.10", "2001:db8:10::a"].flatMap((ip) => [
    `/?${new URLSearchParams({ q: `ip:${ip}` })}`, `/address/${encodeURIComponent(ip)}`,
  ]));
  links[0]!.focus();
  for (const link of links.slice(1)) {
    await user.tab();
    expect(document.activeElement).toBe(link);
  }
  await user.tab({ shift: true });
  expect(document.activeElement).toBe(links[2]);
});

test("there are tabs only for what there is data for", async () => {
  renderSearch(tank);
  const tabs = await screen.findByRole("navigation", { name: "About this device" });
  await within(tabs).findByRole("link", { name: "Vulnerabilities 5" });
  expect(within(tabs).getAllByRole("link").map((a) => a.textContent)).toEqual(["Overview", "Services 10", "Vulnerabilities 5", "Network", "Timeline", "Raw data"]);
});

test("a device known only by address says why", async () => {
  renderSearch("/device/dev_10");
  await screen.findByRole("heading", { level: 1, name: "198.51.100.200" });
  expect(screen.getByText(/^None seen, because it's behind a router/)).toBeTruthy();
});

test("renaming it changes the heading", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByRole("button", { name: "Edit name" }));
  const field = screen.getByLabelText("Name");
  expect(document.activeElement).toBe(field);
  await user.keyboard("vault{Enter}");
  await screen.findByRole("heading", { level: 1, name: "vault" });
  expect(screen.queryByLabelText("Name")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Edit name" }));
});

test("a user can say what kind of device it is, and leave it to the rules again", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByText("Correct what it is"));
  const choice = await screen.findByLabelText("Type", { selector: "select" });
  const section = screen.getByText("Type", { selector: "dt" }).nextElementSibling as HTMLElement;
  expect(section.textContent).toContain("Probably storage");
  expect(screen.getByText("Why").closest("details")!.textContent).toContain('mdns.service "_smb._tcp"');
  await user.selectOptions(choice, "webcam");
  await waitFor(() => expect(section.textContent).toContain("camera set by hand. Panoptes takes it for probably storage"));
  expect(within(section).getByRole("link", { name: "camera" }).getAttribute("href")).toBe("/?q=device.type%3Awebcam");
  await user.selectOptions(choice, "What Panoptes finds");
  await waitFor(() => expect(section.textContent).toContain("Probably storage"));
});

test("a user can say who made it and what it runs, and take it back", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByText("Correct what it is"));
  await user.click(await screen.findByRole("button", { name: "Edit made by" }));
  expect(screen.getByLabelText<HTMLInputElement>("Made by", { selector: "input" }).maxLength).toBe(64); // the server takes no more
  await user.type(screen.getByLabelText("Made by", { selector: "input" }), "Example{Enter}");
  const made = await screen.findByText("Made by", { selector: "dt" });
  expect(made.nextElementSibling!.textContent).toBe("Example");
  const choice = screen.getByLabelText("System", { selector: "select" });
  await user.selectOptions(choice, "Debian");
  await waitFor(() => expect(screen.getByText("System", { selector: "dt" }).nextElementSibling!.textContent).toBe("Debian"));
  expect(screen.getByText(/^Somebody here has said the .*system\.$/).textContent).toBe("Somebody here has said the maker and system.");
  await user.selectOptions(choice, "What Panoptes finds");
  await waitFor(() => expect(screen.queryByText("System", { selector: "dt" })).toBeNull());
});

test("a user can say that it's a virtual machine, or that it's none", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByText("Correct what it is"));
  const choice = await screen.findByLabelText("Virtual machine", { selector: "select" });
  expect([...choice.querySelectorAll("option")].map((o) => o.textContent)).toEqual(["What Panoptes finds", "No", "On bhyve", "On Hyper-V", "On KVM", "On Nutanix", "On Parallels", "On Proxmox", "On VirtualBox", "On VMware", "On Xen", "Yes, but not known on what"]);
  const type = screen.getByText("Type", { selector: "dt" }).nextElementSibling as HTMLElement;
  await user.selectOptions(choice, "On VMware");
  await waitFor(() => expect(type.textContent).toContain("Virtual machine on VMware"));
  await user.selectOptions(choice, "What Panoptes finds");
  await waitFor(() => expect(type.textContent).not.toContain("irtual machine"));
});

test("a user can say that it's a reverse proxy, or that it's none", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByText("Correct what it is"));
  const choice = await screen.findByLabelText("Reverse proxy", { selector: "select" });
  expect([...choice.querySelectorAll("option")].map((o) => o.textContent)).toEqual([
    "What Panoptes finds", "No", "With Caddy", "With HAProxy", "With Ingress NGINX", "With Kong", "With Nginx Proxy Manager", "With Traefik", "With Varnish", "Yes, with something else",
  ]);
  const said = () => screen.queryByText("Works as", { selector: "dt" })?.nextElementSibling?.textContent;
  expect(said()).toBeUndefined();
  await user.selectOptions(choice, "With HAProxy");
  await waitFor(() => expect(said()).toBe("Reverse proxy, HAProxyIt passes requests on to other machines or programs. Somebody here has said so."));
  await user.selectOptions(choice, "No");
  await waitFor(() => expect(said()).toBe("Somebody here has said that it's no reverse proxy."));
  await user.selectOptions(choice, "What Panoptes finds");
  await waitFor(() => expect(said()).toBeUndefined());
});

test.each([
  [1, false],
  [0.9, false],
  [Math.fround(0.9), false],
  [0.89, true],
  [0, true],
])("a kind that the rules give %d is probable: %s", (confidence, probable) => {
  expect(unsure(confidence)).toBe(probable);
});

test("escape leaves the name as it was", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByRole("button", { name: "Edit name" }));
  await user.keyboard("vault{Escape}");
  expect(screen.queryByLabelText("Name")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Edit name" }));
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("tank");
});

test("cancelling a model correction returns focus to its own Edit button", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.click(await screen.findByText("Correct what it is"));
  await user.click(await screen.findByRole("button", { name: "Edit model" }));
  expect(screen.getByLabelText("Model", { selector: "input" })).toHaveProperty("maxLength", 64);
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Edit model" }));
});

test("notes that couldn't be saved aren't lost", async () => {
  const user = userEvent.setup();
  renderSearch(tank, { update: () => Promise.reject(new ConnectError("the database is read-only", Code.Internal)) });
  await user.click(await screen.findByRole("button", { name: "Edit notes" }));
  await user.keyboard(" Really.");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/the database is read-only/i);
  expect(screen.getByLabelText<HTMLTextAreaElement>("Notes").value).toContain("Really.");
});

/** The device as a server sends it that knows about revisions. The sample is like an older one. */
const withRevision = (sample: ReturnType<typeof createSampleApi>) => async (id: string) => {
  const device = await sample.device(id);
  return { ...device, edits: { ...device.edits, revision: "r1" } };
};

test("an older server gets all the tags, because it only knows how to replace them", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  const { tags } = (await sample.device("dev_02")).edits;
  const update = vi.fn(sample.update);
  renderSearch(tank, { update, device: sample.device });
  await user.type(await screen.findByLabelText("New tag"), "rack 4{Enter}");
  await waitFor(() => expect(update).toHaveBeenCalledWith("dev_02", { tags: [...tags, "rack 4"] }));
  await user.click(await screen.findByRole("button", { name: `Take the tag ${tags[0]} off` }));
  await waitFor(() => expect(update).toHaveBeenLastCalledWith("dev_02", { tags: [...tags.slice(1), "rack 4"] }));
});

test.each([Code.NotFound, Code.Unavailable])("notes that somebody is writing stay when the page can't be brought up to date (%i)", async (code) => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  let down = false;
  const asked = vi.fn((id: string) => (down ? Promise.reject(new ConnectError("it isn't there", code)) : sample.device(id)));
  renderSearch(tank, { device: asked, update: () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)) });
  await user.click(await screen.findByRole("button", { name: "Edit notes" }));
  await user.keyboard(" Really.");
  down = true;
  // Somebody else has ticked it, so the page asks for the device once more.
  await user.click(screen.getByLabelText("It belongs here"));
  if (code === Code.NotFound) await screen.findByText(/^This is gone now/);
  else await waitFor(() => expect(asked).toHaveBeenCalledTimes(4), { timeout: 10_000 }); // it tries three times
  expect(screen.getByLabelText<HTMLTextAreaElement>("Notes").value).toContain("Really.");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Edit notes" })).toBeNull());
});

test("notes that somebody else has changed say so, even if theirs can't be fetched", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  let down = false;
  renderSearch(tank, {
    device: (id) => (down ? Promise.reject(new ConnectError("no answer", Code.Unavailable)) : sample.device(id)),
    update: () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)),
  });
  await user.click(await screen.findByRole("button", { name: "Edit notes" }));
  await user.keyboard(" Really.");
  down = true;
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/^That wasn't saved, because it has changed/);
  expect(screen.getByLabelText<HTMLTextAreaElement>("Notes").value).toContain("Really.");
});

test("a tag that an older server didn't add or remove isn't silently lost", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  renderSearch(tank, { device: withRevision(sample), update: withRevision(sample) });
  const field = await screen.findByLabelText<HTMLInputElement>("New tag");
  await user.type(field, "rack 4{Enter}");
  expect((await screen.findByRole("alert")).textContent).toBe("The tag wasn't added. Load the page again, and then try once more.");
  expect(field.value).toBe("rack 4");
  await user.click(screen.getByRole("button", { name: "Take the tag critical off" }));
  expect((await screen.findByRole("alert")).textContent).toBe("The tag wasn't removed. Load the page again, and then try once more.");
});

test("after a conflict on notes, Save mine anyway saves and Cancel then Edit starts from theirs", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  let rev = "r1";
  const device = async (id: string) => {
    const d = await sample.device(id);
    return { ...d, edits: { ...d.edits, revision: rev } };
  };
  const update = vi.fn(async (id: string, changes: Parameters<typeof sample.update>[1]) => {
    if (changes.revision !== rev) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
    rev = rev === "r1" ? "r2" : `${rev}+`;
    const d = await sample.update(id, changes);
    return { ...d, edits: { ...d.edits, revision: rev } };
  });
  renderSearch(tank, { device, update });
  await user.click(await screen.findByRole("button", { name: "Edit notes" }));
  const notes = screen.getByLabelText<HTMLTextAreaElement>("Notes");
  await user.clear(notes);
  await user.type(notes, "Mine first");
  await sample.update("dev_02", { notes: "Theirs first" });
  rev = "r2";
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Theirs first");
  // Cancel then Edit opens their version, and saving goes through with the fresh revision.
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await screen.findByText("Theirs first");
  await user.click(screen.getByRole("button", { name: "Edit notes" }));
  const reopened = screen.getByLabelText<HTMLTextAreaElement>("Notes");
  expect(reopened.value).toBe("Theirs first");
  await user.clear(reopened);
  await user.type(reopened, "Mine second");
  await sample.update("dev_02", { notes: "Theirs second" });
  rev = "r3";
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Theirs second");
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await screen.findByText("Mine second");
  expect(update.mock.calls.at(-1)![1]).toEqual({ notes: "Mine second", revision: "r3" });
});

test("notes that somebody is writing stay when the device merges into another", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  let merged = false;
  const device = async (id: string) => {
    const d = await sample.device(id === "dev_merged" ? "dev_02" : id);
    return merged ? { ...d, id: "dev_merged" } : d;
  };
  const update = vi.fn(async (id: string, changes: Parameters<typeof sample.update>[1]) => {
    const d = await sample.update(id === "dev_merged" ? "dev_02" : id, changes);
    return merged ? { ...d, id: "dev_merged" } : d;
  });
  renderSearch(tank, { device, update });
  await user.click(await screen.findByRole("button", { name: "Edit notes" }));
  const notes = screen.getByLabelText<HTMLTextAreaElement>("Notes");
  await user.clear(notes);
  await user.type(notes, "Still typing during merge");
  merged = true;
  // Ticking "It belongs here" fetches the merged device ID; the open notes form must not remount.
  await user.click(screen.getByLabelText("It belongs here"));
  await waitFor(() => expect(update).toHaveBeenCalled());
  expect(screen.getByLabelText<HTMLTextAreaElement>("Notes").value).toBe("Still typing during merge");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText("Still typing during merge");
});

test("tags can be added and removed", async () => {
  const user = userEvent.setup();
  renderSearch(tank);
  await user.type(await screen.findByLabelText("New tag"), "rack 4{Enter}");
  await screen.findByRole("link", { name: "rack 4" });
  await user.click(await screen.findByRole("button", { name: "Take the tag critical off" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Take the tag critical off" })).toBeNull());
  expect(screen.getByRole("link", { name: "rack 4" }).getAttribute("href")).toBe("/?q=tag%3A%22rack+4%22");
});

test("what Panoptes tagged it with is shown, and never saved as the user's", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  const update = vi.fn(sample.update);
  renderSearch(tank, { update, device: withRevision(sample) });
  const ours = await screen.findByRole("list", { name: "Tags by Panoptes" });
  expect(ours.textContent).toBe("cert-expiringdatabase");
  expect(within(ours).getByRole("link", { name: "database" }).getAttribute("href")).toBe("/?q=tag%3Adatabase");
  expect(within(ours).queryByRole("button")).toBeNull();
  await user.type(screen.getByLabelText("New tag"), "rack 4{Enter}");
  await waitFor(() => expect(update).toHaveBeenCalledWith("dev_02", { addTags: ["rack 4"] }));
});

/** What's known about a service, by its names. */
const factsOf = (service: HTMLElement) => Object.fromEntries([...service.querySelectorAll(".factlist > div")].map((d) => [d.querySelector("dt")!.textContent!, d.querySelector("dd")!.textContent!]));

test("services are two tables, first what's open and then what's announced, with the whole banner below a line", async () => {
  renderSearch(`${tank}/services`);
  await screen.findAllByRole("link", { name: "Exploited elsewhere" }); // which another call says
  const rows = async (name: string) => within(await screen.findByRole("table", { name })).getAllByRole("row").slice(1).map((row) => [...row.children].map((cell) => cell.textContent!.trim()));
  expect(await rows("Open ports")).toEqual([
    ["22/tcp", "OpenSSH 9.2p1 SSH", "", "", "42 minutes ago"],
    ["80/tcp", "nginx 1.24.0 Web", "Exploited elsewhereLeads to https://tank.example.com/", "", "42 minutes ago"],
    ["443/tcp", "nginx 1.24.0 Web over TLS", "Exploited elsewhereTamarind Station – Sign in", "Expires in 12 days", "42 minutes ago"],
    ["445/tcp", "SMB", "", "", "42 minutes ago"],
    ["5432/tcp", "PostgreSQL", "", "Expires in 12 days", "42 minutes ago"],
  ]);
  // What only machines read isn't on the line.
  expect((await rows("Announced services")).map((row) => row.slice(0, 3))).toEqual([
    ["9/tcp", "mDNS", "_adisk._tcp, tank"], ["22/tcp", "mDNS", "_ssh._tcp, tank"], ["137/udp", "NetBIOS", "TANK, WORKGROUP"], ["445/tcp", "mDNS", "_smb._tcp, tank"], ["1900/udp", "UPnP", "upnp:rootdevice, Tamarind/7.2 UPnP/1.0"],
  ]);
  expect(screen.getAllByRole("link", { name: "Exploited elsewhere" })[0]!.getAttribute("href")).toBe("/device/dev_02/vulnerabilities");
  const upnp = await openService("Port 1900, upnp, announced");
  expect(upnp.querySelector("pre")?.textContent).toMatch(/^NOTIFY \* HTTP\/1\.1\nHOST: [^]*USN: uuid:/);
});

test("a link to a service opens its line, also if it's one of many that are announced", async () => {
  const device = await createSampleApi().device("dev_02");
  const web = device.services.find((s) => s.port === 443)!;
  renderSearch(`${tank}/services#${web.key}`);
  await screen.findByRole("region", { name: "Port 443, http" });
  expect(document.activeElement?.textContent).toBe("443/tcp");
  expect(screen.getAllByRole("region", { name: /^Port/ })).toHaveLength(1);
  cleanup();
  const mdns = device.services.find((s) => s.source === "passive")!;
  const services = Array.from({ length: 30 }, (_, i) => ({ ...mdns, key: `a${i}`, port: 7000 + i }));
  renderSearch(`${tank}/services#a25`, { device: async () => ({ ...device, services }) });
  await screen.findByRole("region", { name: "Port 7025, mdns, announced" });
  const lines = () => within(screen.getByRole("table", { name: "Announced services" })).getAllByRole("button");
  expect(lines()).toHaveLength(11);
  await userEvent.click(screen.getByRole("button", { name: "Show 19 more" }));
  expect(lines()).toHaveLength(30);
});

test("many ports that say nothing are plates below the table, and each leads to its line", async () => {
  const device = await createSampleApi().device("dev_02");
  const [ssh] = device.services.filter((s) => s.source === "active");
  const silent = (port: number): Service => ({ ...ssh!, key: `t${port}`, port, protocol: "", product: undefined, version: undefined, data: "", fields: [{ filter: "has_ssl", value: "false" }, { filter: "hash", value: "0" }] });
  const show = (count: number) => renderSearch(`${tank}/services`, { device: async () => ({ ...device, services: [ssh!, silent(9100), ...Array.from({ length: count }, (_, i) => silent(7000 + i))] }) });
  const lines = async () => within(await screen.findByRole("table", { name: "Open ports" })).getAllByRole("button").map((b) => b.textContent);
  show(6);
  // What's usually at a port is worth a line.
  expect(await lines()).toEqual(["22/tcp", "9100/tcp"]);
  expect(screen.getByText("6 more ports are open, and say nothing")).toBeTruthy();
  await userEvent.click(screen.getByRole("link", { name: "7003/tcp" }));
  expect(await lines()).toEqual(["22/tcp", "7003/tcp", "9100/tcp"]);
  expect(document.activeElement?.textContent).toBe("7003/tcp");
  cleanup();
  // A few are lines like any other.
  show(3);
  expect(await lines()).toEqual(["22/tcp", "7000/tcp", "7001/tcp", "7002/tcp", "9100/tcp"]);
});

test("a certificate that has expired is red, and one that's good for long is quiet", async () => {
  const device = await createSampleApi().device("dev_02");
  const web = device.services.find((s) => s.port === 443)!;
  const days = (n: number) => new Date(Date.now() + n * 86_400_000 + 3_600_000);
  const services = [[1, -41, true], [2, 12, false], [3, 300, false]].map(([port, left, expired]) => ({ ...web, key: `c${port}`, port: port as number, certificate: { ...web.certificate!, expires: days(left as number), expired: expired as boolean } }));
  renderSearch(`${tank}/services`, { device: async () => ({ ...device, services }) });
  const cells = within(await screen.findByRole("table", { name: "Open ports" })).getAllByRole("row").slice(1).map((row) => row.children[3]!.firstElementChild!);
  expect(cells.map((c) => [c.className, c.textContent])).toEqual([["flag", "Expired 40 days ago"], ["certificate-line__alarm", "Expires in 12 days"], ["quiet", expect.stringMatching(/^Until \w+ \d+/)]]);
});

test("a probed service says what it is, what it shows and until when its certificate is good", async () => {
  renderSearch(`${tank}/services`);
  const web = await openService("Port 443, http");
  expect(screen.getByRole("link", { name: "TLS" }).getAttribute("href")).toBe("/?q=has_ssl%3Atrue");
  expect(within(web).getByRole("link", { name: "Tamarind Station – Sign in" }).getAttribute("href")).toBe(
    `/?${new URLSearchParams({ q: 'http.title:"Tamarind Station – Sign in"' })}`,
  );
  expect(factsOf(web)).toMatchObject({
    "Certificate for": "tank.example.com, tank", "Signed by": "Fernwood Internal CA", Certificate: expect.stringMatching(/^Expires in 12 days, issued [A-Z]\w+ \d+/),
    Address: "192.0.2.10", "First seen": expect.stringMatching(/^\d+ months ago$/),
  });
  // For machines, so it's with the fingerprints.
  expect(within(web).getByText("Software ID (CPE)").closest("details")).not.toBeNull();
});

test("what a router says at each of its addresses is one line, on every page about it", async () => {
  const device = await createSampleApi().device("dev_02");
  const web = device.services.find((s) => s.port === 443)!;
  const services = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].flatMap((ip) => [443, 8443].map((port) => ({ ...web, key: `${ip}-${port}`, ip, port })));
  services.push({ ...web, key: "alone", ip: "192.0.2.3", port: 9443 });
  const show = (path: string) => renderSearch(`${tank}${path}`, { device: async () => ({ ...device, services }) });
  show("");
  const answers = await screen.findByRole("region", { name: "What answers" });
  expect(within(answers).getAllByRole("article").map((a) => within(a).getByRole("link", { name: /^Port / }).textContent)).toEqual(["443", "8443", "9443"]);
  expect(screen.getByRole("link", { name: "Services 3" })).toBeTruthy();
  cleanup();
  show("/services#192.0.2.2-8443");
  const table = await screen.findByRole("table", { name: "Open ports" });
  const lines = within(table).getAllByRole("button", { name: /\/tcp$/ }).map((b) => [b.textContent, b.closest("tr")!.children[3]!.textContent, b.getAttribute("aria-expanded")]);
  expect(lines).toEqual([["443/tcp", "3 addresses", "false"], ["8443/tcp", "3 addresses", "true"], ["9443/tcp", "192.0.2.3", "false"]]);
  expect(factsOf(await screen.findByRole("region", { name: "Port 8443, http" }))).toMatchObject({ Addresses: "192.0.2.1, 192.0.2.2, 192.0.2.3" });
});

test("what a page is comes first, then what it's built with, and what it only fetches unfolds on the overview", async () => {
  const user = userEvent.setup();
  const device = await createSampleApi().device("dev_02");
  const technologies = [["cdnjs", "CDN"], ["Google Fonts", "Font scripts"], ["jQuery", "JavaScript libraries"], ["PHP", "Programming languages"], ["WordPress", "CMS"], ["Bootstrap", "UI frameworks"]].map(([name, kind]) => ({ name: name!, kind }));
  renderSearch(tank, { device: async () => ({ ...device, services: [{ ...device.services.find((s) => s.technologies)!, technologies }] }) });
  const section = await screen.findByRole("region", { name: "Web technologies" });
  const kinds = (all: Element) => [...all.querySelectorAll("dt")].map((dt) => dt.textContent);
  expect(kinds(section)).toEqual(["CMS", "Programming languages", "UI frameworks", "JavaScript libraries", "CDN", "Font scripts"]);
  const more = section.querySelector("details")!;
  expect([more.open, kinds(more)]).toEqual([false, ["CDN", "Font scripts"]]);
  await user.click(within(more).getByText(/^2 more/));
  expect(more.open).toBe(true);
});

test("web technologies keep every reported version once across services", async () => {
  const device = await createSampleApi().device("dev_02");
  const web = device.services.find((s) => s.technologies)!;
  const services = ["3.10.0", "3.6.0", "3.6.0", undefined].map((version, i) => ({
    ...web,
    key: `web-${i}`,
    port: 443 + i,
    technologies: [{ name: "jQuery", kind: "JavaScript libraries", version }],
  }));
  renderSearch(tank, { device: async () => ({ ...device, services }) });
  const section = await screen.findByRole("region", { name: "Web technologies" });
  expect(within(section).getAllByRole("link").map((a) => a.textContent)).toEqual(["jQuery", "3.6.0", "3.10.0"]);
  expect(within(section).getByRole("link", { name: "jQuery" }).parentElement!.textContent).toBe("jQuery 3.6.0, 3.10.0");
  for (const version of ["3.6.0", "3.10.0"]) {
    const link = within(section).getByRole("link", { name: version });
    expect(link.getAttribute("href")).toBe(`/?${new URLSearchParams({ q: `http.component_version:"jQuery ${version}"` })}`);
  }
});

test("a technology that the software's own name says isn't there again", async () => {
  const device = await createSampleApi().device("dev_02");
  const web = device.services.find((s) => s.technologies)!;
  const made = (more: Partial<Service>) => ({ device: async () => ({ ...device, services: [{ ...web, technologies: [{ name: "Grafana", kind: "Dashboards" }, { name: "jQuery", kind: "JavaScript libraries" }], ...more }] }) });
  renderSearch(tank, made({ product: "Grafana" }));
  const section = await screen.findByRole("region", { name: "Web technologies" });
  expect(section.textContent).toBe("Web technologiesJavaScript librariesjQuery");
  cleanup();
  renderSearch(tank, made({ product: "Grafana", technologies: [{ name: "Grafana", kind: "Dashboards" }] }));
  await screen.findByRole("region", { name: "What answers" });
  expect(screen.queryByRole("region", { name: "Web technologies" })).toBeNull();
});

test("a matching product or app hides only the version it already shows", async () => {
  const device = await createSampleApi().device("dev_02");
  const web = device.services.find((s) => s.technologies)!;
  const made = (version?: string, app = "2.0") => ({ device: async () => ({ ...device, services: [{
    ...web, product: "Example", version,
    fields: [{ filter: "app", value: "Test App" }, { filter: "app.version", value: app }],
    technologies: [{ name: "example", version: "1.2" }, { name: "Test App", version: "2.0" }],
  }] }) });
  renderSearch(tank, made());
  const section = await screen.findByRole("region", { name: "Web technologies" });
  expect(within(section).getAllByRole("link").map((a) => a.textContent)).toEqual(["example", "1.2"]);
  cleanup();
  renderSearch(`${tank}/services`, made("1.1"));
  const service = await openService("Port 443, http");
  expect(within(service).getByRole("link", { name: "1.2" }).getAttribute("href")).toBe(`/?${new URLSearchParams({ q: 'http.component_version:"example 1.2"' })}`);
  expect(within(service).getAllByRole("link", { name: "Test App" })).toHaveLength(1);
  cleanup();
  renderSearch(tank, made("1.2", "1.0"));
  const app = await screen.findByRole("region", { name: "Web technologies" });
  expect(within(app).getAllByRole("link").map((a) => a.textContent)).toEqual(["Test App", "2.0"]);
  cleanup();
  renderSearch(tank, made("1.2"));
  await screen.findByRole("region", { name: "What answers" });
  expect(screen.queryByRole("region", { name: "Web technologies" })).toBeNull();
});

test("web technologies are by kind, on the overview and with their service, and each finds who else uses it", async () => {
  const sample = createSampleApi();
  const logo = "/api/v1/logos/jquery";
  const device = async (id: string) => {
    const it = await sample.device(id);
    const all = it.services.map((s) => ({ ...s, logo: s.product === "nginx" ? "/api/v1/logos/nginx" : undefined }));
    const services = all.map((s) => (s.technologies ? { ...s, technologies: [...s.technologies.map((t) => (t.name === "jQuery" ? { ...t, version: "3.6.0", logo } : t)), { name: "Lodash", kind: "JavaScript libraries" }, { name: "Something" }] } : s));
    const [web] = services.filter((s) => s.technologies);
    return { ...it, services: [...services, { ...web!, key: "another", port: 8443, technologies: web!.technologies!.slice(0, 1) }] };
  };
  // Its page belongs to Tamarind Station, which the overview says already.
  const kinds = ["JavaScript frameworksReact", "JavaScript librariesjQuery 3.6.0Lodash", "OthersSomething"];
  renderSearch(tank, { device });
  const all = (await screen.findByRole("heading", { name: "Web technologies" })).closest("section")!;
  expect([...all.querySelectorAll("dl > div")].map((d) => d.textContent)).toEqual(kinds); // each once, also if two services use it
  expect(within(all).getByRole("link", { name: "jQuery" }).getAttribute("href")).toBe(`/?${new URLSearchParams({ q: "http.component:jQuery" })}`);
  expect([...all.querySelectorAll("img")].every((i) => i.classList.contains("logo--boxed"))).toBe(true); // so the words line up
  // The word stands without a logo as well, and nothing is in its place.
  expect([...all.querySelectorAll("img")].map((i) => [i.getAttribute("src"), i.getAttribute("alt"), i.parentElement!.textContent])).toEqual([[logo, "", "jQuery 3.6.0"]]);
  expect(within(all).getByRole("link", { name: "3.6.0" }).getAttribute("href")).toBe(`/?${new URLSearchParams({ q: 'http.component_version:"jQuery 3.6.0"' })}`);
  expect(within(all).getByRole("link", { name: "Lodash" }).parentElement!.childElementCount).toBe(1);
  expect((await screen.findAllByRole("link", { name: "nginx" }))[0]!.previousElementSibling!.getAttribute("src")).toBe("/api/v1/logos/nginx");
  cleanup();

  renderSearch(`${tank}/services`, { device });
  const web = await openService("Port 443, http");
  expect([...web.querySelectorAll(".technologies > div")].map((d) => d.textContent)).toEqual(kinds);
  expect(document.querySelector(".services__software img")!.getAttribute("src")).toBe("/api/v1/logos/nginx");
  expect(web.textContent).not.toMatch(/Web technology|Kind of/);
  cleanup();

  renderSearch(tank, { device: async (id) => ({ ...(await sample.device(id)), services: [] }) });
  await screen.findByRole("heading", { level: 1, name: "tank" });
  expect(screen.queryByRole("heading", { name: "Web technologies" })).toBeNull();
});

test("a key that others have too leads to all of them", async () => {
  const sample = createSampleApi();
  const show = async (sameKey?: number) => {
    renderSearch(`${tank}/services`, {
      async device(id) {
        const device = await sample.device(id);
        return { ...device, services: device.services.map((s) => (s.protocol === "ssh" ? { ...s, sameKey } : s)) };
      },
    });
    return openService("Port 22, ssh");
  };
  const ssh = await show(3);
  expect(factsOf(ssh)["Same key on"]).toBe("3 other devices");
  const others = within(ssh).getByRole("link", { name: "3 other devices" });
  expect(others.getAttribute("href")).toMatch(/^\/\?q=ssh\.fingerprint%3ASHA256/);
  expect(others.className).toBe("pivot"); // these are words, and not a fingerprint
  cleanup();
  expect(factsOf(await show(1))["Same key on"]).toBe("1 other device");
  cleanup();
  expect(factsOf(await show())).not.toHaveProperty("Same key on");
});

test("fingerprints find other devices with the same thing", async () => {
  const user = userEvent.setup();
  renderSearch(`${tank}/services`);
  const web = await openService("Port 443, http");
  await user.click(within(web).getByText("Encryption and fingerprints"));
  const term = within(web).getByText("Favicon hash").closest("div")!;
  expect(within(term).getByRole("link").getAttribute("href")).toMatch(/^\/\?q=http\.favicon\.hash%3A/);
  // These are among the facts already.
  expect(within(web).queryByText("ssl.cert.issuer.cn")).toBeNull();
});

test("a web page says what it belongs to, apart from the server that serves it", async () => {
  renderSearch(`${tank}/services`);
  const web = await openService("Port 443, http");
  expect(factsOf(web)["Belongs to"]).toBe("Tamarind Station 7.2");
  expect(within(web).getByRole("link", { name: "7.2" }).getAttribute("href")).toBe("/?q=app.version%3A%227.2%22");
  // It isn't there by the name of its filter again.
  expect(within(web).queryByText("app")).toBeNull();
  expect(factsOf(await openService("Port 80, http"))).not.toHaveProperty("Belongs to");
});

test("what a device says of itself stands with the port that said it, and leads to others that say the same", async () => {
  renderSearch("/device/dev_20/services");
  await screen.findByRole("heading", { level: 1, name: "phone-201" });
  const web = await openService("Port 80, http");
  expect(factsOf(web)).toMatchObject({ "Maker, it says": "Meridian", "Model, it says": "M7", "Serial number, it says": "MRD7-0042-1187", "Firmware, it says": "5.9.2" });
  expect(within(web).getByRole("link", { name: "MRD7-0042-1187" }).getAttribute("href")).toBe("/?q=self.serial%3AMRD7-0042-1187");
  expect(within(web).queryByText("self.serial")).toBeNull();
});

test("a printer's toner and pages are one line, with when they were read", async () => {
  renderSearch("/device/dev_03/services");
  await screen.findByRole("heading", { level: 1, name: "prn-front-desk" });
  const ipp = await openService("Port 631, http");
  expect(factsOf(ipp)["Supplies"]).toMatch(/^Black toner 40%, Drum not empty, Waste container about 75% full, 12,408 pages printed, read (at|yesterday at|on) [^.]+$/);
  expect((await openService("Port 80, http")).textContent).not.toContain("toner");
});

test("file sharing on both of its ports is found fault with once", async () => {
  const sample = createSampleApi();
  const smb = (port: number, ip: string): Service => ({
    key: `tcp-${port}-${ip}`, port, ip, transport: "tcp", protocol: "smb", source: "active", data: "SMB 3.1.1", noLogin: false, firstSeen: new Date(), lastSeen: new Date(),
    fields: [{ filter: "smb.version", value: "1" }, { filter: "smb.signing", value: "optional" }],
  });
  const faults = async (...services: Service[]) => {
    renderSearch(`${tank}/services`, { device: async (id) => ({ ...(await sample.device(id)), services }) });
    for (const { port } of services) await openService(`Port ${port}, smb`);
    const found = screen.getAllByRole("region", { name: /^Port/ }).filter((r) => r.textContent!.includes("SMB 1, which is outdated")).map((r) => r.getAttribute("aria-label"));
    cleanup();
    return found;
  };
  expect(await faults(smb(139, "192.0.2.1"), smb(445, "192.0.2.1"))).toEqual(["Port 445, smb"]);
  // Alone, or at another address, it's something of its own.
  expect(await faults(smb(139, "192.0.2.1"))).toEqual(["Port 139, smb"]);
  expect(await faults(smb(139, "192.0.2.1"), smb(445, "192.0.2.2"))).toEqual(["Port 139, smb", "Port 445, smb"]);
});

test("outdated encryption is said in words, with a way to all that have it", async () => {
  renderSearch(`${tank}/services`);
  const shares = await openService("Port 445, smb");
  expect(shares.textContent).toContain("It still takes SMB 1, which is outdated.");
  expect(shares.textContent).toContain("It doesn't insist on signed messages, so somebody in between could change them.");
  expect(within(shares).getByRole("link", { name: "SMB 1" }).getAttribute("href")).toBe("/?q=smb.version%3A%221%22");
  // Only the newest version was tried here, so nothing is said to be fine.
  const database = await openService("Port 5432, postgresql");
  expect(database.textContent).toContain("It agreed on TLS 1.3. Older versions weren't tried.");
  const web = await openService("Port 443, http");
  expect(web.textContent).not.toMatch(/outdated|weren't tried/);
});

test.each([
  [[["ssl.version", "tlsv1"], ["ssl.version", "tlsv1.1"], ["ssl.version", "tlsv1.2"]], "It still takes TLS 1.0 and TLS 1.1, which are outdated."],
  [[["ssl.version", "tlsv1"]], "It only takes TLS 1.0, which is outdated."],
  [[["ssh.weak", "3des-cbc"], ["ssh.weak", "hmac-md5"], ["ssh.weak", "ssh-dss"]], "It still offers outdated algorithms: 3des-cbc, hmac-md5 and ssh-dss."],
  [[["smb.version", "1"], ["smb.signing", "off"]], "It only takes SMB 1, which is outdated.It can't sign messages, so somebody in between could change them."],
])("%j", async (fields, says) => {
  const sample = createSampleApi();
  renderSearch(`${tank}/services`, {
    async device(id) {
      const device = await sample.device(id);
      return { ...device, services: [{ ...device.services[0]!, source: "active", otherTlsUntried: true, fields: fields.map(([filter, value]) => ({ filter: filter!, value: value! })) }] };
    },
  });
  const [{ port, protocol }] = (await sample.device("dev_02")).services as [Service];
  const service = await openService(`Port ${port}, ${protocol}`);
  expect(service.textContent).toContain(says);
  expect(service.textContent).not.toContain("weren't tried");
});

test("a database that asks for no login is pointed out", async () => {
  renderSearch("/device/dev_0e/services");
  // That's on the line, before anybody opens it.
  expect((await screen.findByText("Answers without a password", { selector: ".flag" })).closest("tr")!.textContent).toMatch(/^6379\/tcp/);
});

test("a port that answers without saying what it is has what's usually there, and no way to search for that", async () => {
  renderSearch("/device/dev_03/services");
  const port = await openService("Port 9100, usually printing");
  expect(port.querySelector("pre")).toBeNull();
  const usual = screen.getByText("Usually printing");
  expect(usual.closest("a")).toBeNull();
  expect(within(port).getAllByRole("link").map((a) => a.getAttribute("href")).filter((href) => /protocol|product/.test(href!))).toEqual([]);
});

test("nothing is guessed about a port that has said something, or that isn't known for one thing", async () => {
  const sample = createSampleApi();
  const { services } = await sample.device("dev_02");
  const some = services.find((s) => s.source === "active")!;
  const silent = (port: number, more: Partial<Service> = {}): Service => ({ ...some, key: `${port}-${more.transport ?? "tcp"}`, port, transport: "tcp", protocol: "", product: undefined, version: undefined, data: "", fields: [], ...more });
  const all = [silent(135), silent(111, { data: "\\x01" }), silent(514, { transport: "udp" }), silent(8009), silent(2049, { protocol: "nfs" })];
  renderSearch(`${tank}/services`, { device: async (id) => ({ ...(await sample.device(id)), services: all }) });
  const lines = within(await screen.findByRole("table", { name: "Open ports" })).getAllByRole("row").slice(1);
  expect(lines.map((row) => [...row.children].slice(0, 2).map((cell) => cell.textContent!.trim()))).toEqual([["111/tcp", "Unknown protocol"], ["135/tcp", "Usually Windows RPC"], ["514/udp", "Unknown protocol"], ["2049/tcp", "NFS"], ["8009/tcp", "Unknown protocol"]]);
});

test("a very long banner starts out cut short", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  renderSearch(`${tank}/services`, {
    async device(id) {
      const device = await sample.device(id);
      return { ...device, services: [{ ...device.services[0]!, data: "x".repeat(20_000) }] };
    },
  });
  await userEvent.click(await screen.findByRole("button", { name: /^\d+\/(tcp|udp)$/ }));
  const all = await screen.findByRole("button", { name: "Show all 20,000 characters" });
  expect(document.querySelector("pre")?.textContent).toHaveLength(8_000);
  await user.click(all);
  expect(document.querySelector("pre")?.textContent).toHaveLength(20_000);
});

test.each(["", "/services", "/raw", "/timeline"])("hostile text is only text on %s", async (tab) => {
  renderSearch(hostile + tab);
  const heading = await screen.findByRole("heading", { level: 1 });
  await waitFor(() => expect(screen.queryByText(/^Loading/)).toBeNull());
  expect(heading.textContent).toBe("Free Wi-Fi \\u202egnp.tesni\\u202c");
  expect(document.title).toContain("\\u202e");
  expect(document.querySelector("main script")).toBeNull();
  expect(strayImages()).toEqual([]);
  expect(document.body.textContent).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b\x1b]/);
});

test("the timeline goes back to the beginning", async () => {
  const user = userEvent.setup();
  renderSearch(`${tank}/timeline`);
  await user.click(await screen.findByRole("button", { name: "Show earlier changes" }));
  await user.click(await screen.findByRole("button", { name: "Show earlier changes" }));
  const first = await screen.findByText("Seen for the first time");
  expect(first.closest("tr")?.nextElementSibling).toBeNull();
  expect(screen.getByText(/changed tags and notes/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Show earlier changes" })).toBeNull();
});

test("a merged device's old address leads to the one it became", async () => {
  const sample = createSampleApi();
  const app = renderSearch("/device/dev_old/timeline", { device: () => sample.device("dev_02"), timeline: () => sample.timeline("dev_02") });
  await waitFor(() => expect(app.location()).toBe("/device/dev_02/timeline"));
});

test("an ID that isn't there says so", async () => {
  renderSearch("/device/nope");
  expect(await screen.findByRole("heading", { name: "There's no such device" })).toBeTruthy();
  expect(document.querySelector("main")!.textContent).not.toContain("nope");
});

test("the timeline tells a port that closed from one that only went silent", async () => {
  const at = new Date();
  const port = { port: 443, transport: "tcp" };
  const entries: TimelineEntry[] = [
    { at, ip: "192.0.2.10", kind: "page_changed", before: "/api/v1/screenshots/old", port: 443, from: { title: "Tamarind Station", app: "Tamarind Station", login: false }, to: { title: "Tamarind Station – Sign in", app: "Tamarind Station", login: true } },
    { at, kind: "service_started", protocol: "http", ...port, label: "nginx" },
    { at, kind: "service_ended", protocol: "http", ...port },
    { at, kind: "service_ended", protocol: "http", ...port, label: "nginx", silent: true },
    { at, kind: "service_ended", protocol: "mdns", ...port },
  ];
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  await screen.findByText(/maybe filtered/);
  const before = screen.getByRole("button", { name: "Enlarge the previous screenshot of port 443" });
  expect(before.querySelector("img")?.getAttribute("src")).toBe("/api/v1/screenshots/old");
  expect([...document.querySelectorAll(".timeline__what")].map((s) => s.textContent)).toEqual([
    "The page at 192.0.2.10 on port 443 changed from “Tamarind Station” to “Tamarind Station – Sign in”. It now asks for a password",
    "Opened port 443/tcp: nginx",
    "Closed port 443/tcp: Web",
    "Stopped answering on port 443/tcp: nginx, maybe filtered",
    "Stopped announcing mDNS on port 443/tcp",
  ]);
});

test("the timeline has one line for what goes back and forth, with each time below", async () => {
  const user = userEvent.setup();
  const day = (n: number, hour = 12) => new Date(new Date().setHours(hour, 0, 0, 0) - n * 86_400_000);
  const back = (kinds: [string, string], n: number, first: number, more: object) => Array.from({ length: n }, (_, i) => ({ kind: kinds[i % 2]!, at: day(first + i), ...more })) as unknown as TimelineEntry[];
  const entries = [
    ...back(["service_ended", "service_started"], 5, 1, { protocol: "http", port: 8080, transport: "tcp" }),
    ...back(["address_gained", "address_lost"], 6, 10, { ip: "192.0.2.10", space: { id: "m", name: "main" } }),
    ...back(["service_started", "service_ended"], 4, 20, { protocol: "mdns", port: 5353, transport: "udp" }),
  ];
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries, next: "more" }) });
  await screen.findByText(/opened and closed/);
  const rows = [...document.querySelectorAll<HTMLElement>(".timeline tbody tr")];
  const said = rows.map((row) => row.querySelector(".timeline__what")!.textContent!.replace(/When.*/, ""));
  expect(said).toEqual([
    expect.stringMatching(/^Port 8080\/tcp opened and closed twice since \w+ \d+/),
    expect.stringMatching(/^Got and gave up the address 192\.0\.2\.10 in main 3 times since \w+ \d+/),
    expect.stringMatching(/^Started and stopped announcing mDNS on port 5353\/udp at least twice since \w+ \d+/),
  ]);
  expect(rows[0]!.querySelector("th")!.textContent).toBe("Yesterday");
  await user.click(within(rows[0]!).getByText("When"));
  expect([...rows[0]!.querySelectorAll("li")].map((li) => li.textContent!.split(" ").at(-1))).toEqual(["closed", "opened", "closed", "opened", "closed"]);
});

test("the timeline has the day once, where it begins", async () => {
  const at = (hour: number, daysAgo = 0) => new Date(new Date().setHours(hour, 0, 0, 0) - daysAgo * 86_400_000);
  const entries = [at(9), at(8), at(9, 1), at(9, 400)].map((when): TimelineEntry => ({ kind: "went_stale", at: when, unwatchedBy: [] }));
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  await screen.findAllByText("Not seen for a while");
  const days = screen.getAllByRole("rowheader");
  expect(days.map((th) => th.textContent)).toEqual(["Today", "Today", "Yesterday", expect.stringMatching(/, \d{4}$/)]);
  expect(days.map((th) => th.querySelector(".visually-hidden") !== null)).toEqual([false, true, false, false]);
  expect(screen.queryByRole("columnheader", { name: "Before" })).toBeNull(); // no page has changed
  expect(screen.getByRole("link", { name: "Filter its events" }).getAttribute("href")).toMatch(/^\/monitor\/events\?device=/);
});

test("the timeline says what trying every port was good for", async () => {
  const some = Array.from({ length: 10 }, (_, i) => ({ port: 40_001 + i, protocol: "", label: "" }));
  const entries: TimelineEntry[] = [
    { at: new Date(), kind: "ports_found", ports: [{ port: 41_235, protocol: "http", label: "Fern\u202e <b>" }, { port: 50_022, protocol: "ssh", label: "" }], total: 2 },
    { at: new Date(), kind: "ports_found", ports: [{ port: 41_236, protocol: "", label: "" }], total: 1 },
    { at: new Date(), kind: "ports_found", ports: some, total: 60 },
  ];
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  await screen.findByText(/found 1 open one/);
  const [first, second, third] = [...document.querySelectorAll(".timeline__what")].map((s) => s.textContent);
  expect(first).toMatch(/^Scanning every port found 2 open ones that nobody had looked at before: 41235 \(Fern.* <b>\), 50022 \(SSH\)$/);
  expect(first).not.toContain("\u202e");
  expect(second).toBe("Scanning every port found 1 open one that nobody had looked at before: 41236");
  expect(third).toMatch(/40008 and 52 more$/);
});

test("the timeline says what was done to it together with others", async () => {
  const change = (n: number, together: Together): TimelineEntry => ({ at: new Date(Date.now() - n * 60_000), kind: "edited", by: "sam", fields: ["tags"], together });
  const entries = [
    change(1, { others: 14, change: { addTag: "voip" }, undone: false }),
    change(2, { others: 1, change: { removeTag: "voip" }, undone: true }),
    change(3, { others: 0, change: { known: true }, undone: false }),
    change(4, { others: 1200, change: { known: false }, undone: true }),
  ];
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  for (const words of [
    "sam gave it the tag voip, together with 14 other devices", "sam took the tag voip off again, together with 1 other device", "sam said that it belongs here", "sam took back that it belongs here, together with 1,200 other devices",
  ]) await waitFor(() => expect(document.querySelector("main")!.textContent).toContain(words));
});

test("the timeline says what kind of device it is now, and was", async () => {
  const at = new Date();
  const entries: TimelineEntry[] = [
    { at, kind: "classified", from: "printer", to: "print server" },
    { at, kind: "classified", from: "", to: "printer" },
    { at, kind: "classified", from: "<img src=x>", to: "<b>x</b>" },
  ];
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  const link = await screen.findByRole("link", { name: "print server" });
  expect(new URL(link.getAttribute("href")!, "http://x").searchParams.get("q")).toBe('device.type:"print server"');
  expect([...document.querySelectorAll(".timeline__what")].map((s) => s.textContent)).toEqual([
    "Is a different kind of device now: print server, and not printer",
    "It's known now what kind of device it is: printer",
    "Is a different kind of device now: <b>x</b>, and not <img src=x>",
  ]);
  expect(document.querySelector("main img, main b")).toBeNull();
});

test("a list of services that was cut off says so", async () => {
  const device = await createSampleApi().device("dev_02");
  const many = (n: number, source: "passive" | "active") => Array.from({ length: n }, (_, i) => ({ key: `${source}${i}`, port: i + 1, transport: "udp", protocol: "", source, data: "", fields: [], noLogin: false, firstSeen: device.firstSeen, lastSeen: device.lastSeen }));
  const showing = (announced: number, found: number) => renderSearch(`${tank}/services`, { device: async () => ({ ...device, services: [...many(announced, "passive"), ...many(found, "active")] }) });
  showing(512, 3);
  expect((await screen.findByText("There may be more.")).closest("p")!.textContent).toContain("keeps 512 announced services of a device");
  expect(screen.getByRole("link", { name: "Services 515+" })).toBeTruthy();
  cleanup();
  // What workers found on ports isn't cut off.
  showing(511, 3);
  await screen.findByRole("link", { name: "Services 514" });
  expect(screen.queryByText("There may be more.")).toBeNull();
});

test("the timeline says when somebody took a router's address, and when it can be a second card", async () => {
  const at = new Date();
  const contested = { at, kind: "address_contested" as const, ip: "192.0.2.254", space: { id: "a", name: "main" } };
  const vrrp = { protocol: "vrrp", group: 10, mac: "00:00:5e:00:01:0a" };
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries: [{ ...contested, others: [], gateways: [vrrp] }, { ...contested, others: [{ id: "x", name: "printer" }], gateways: [], polled: { id: "c", name: "core-1" } }, { ...contested, others: [{ id: "y", name: "tv" }], gateways: [], also: ["192.0.2.8"] }] }) });
  await screen.findByText(/Uses the address of a router/);
  const said = [...document.querySelectorAll(".timeline__what")].map((e) => e.textContent);
  expect(said).toEqual([
    "Uses the address of a router: 192.0.2.254. It belongs to a virtual gateway, VRRP group 10. If that's no mistake, somebody may be reading everybody's traffic",
    "Another device started using 192.0.2.254: printer. It belongs to a switch or router. If that's no mistake, somebody may be reading everybody's traffic",
    "Another device started using 192.0.2.254: tv. They share 192.0.2.8 too. That's mostly one machine with two network cards",
  ]);
});

test("a device that only a router remembers isn't here, and isn't gone either", async () => {
  const device = await createSampleApi().device("dev_02");
  const now = () => document.querySelector(".device__now")!.textContent;
  const since = new Date(2026, 10, 21, 14, 18);
  const showing = async (more: Partial<Device>) => {
    cleanup();
    renderSearch(tank, { device: async () => ({ ...device, status: "active", lastSeen: new Date(), notWatched: undefined, ...more }) });
    await screen.findByText(/^First seen/);
  };
  await showing({ remembered: since });
  expect(now()).toMatch(/^The router still has its address at OfficeNobody has seen the device itself since November 21/);
  await showing({});
  expect(now()).toMatch(/^Here now/);
  // It has ended by now, so there's no doubt about it any more.
  await showing({ remembered: since, status: "stale" });
  expect(now()).toMatch(/^Not seen for/);
  expect(now()).toMatch(/Last seen at \w+ on November 21/);
});

test("what Panoptes can't know for sure is said below the name", async () => {
  const device = await createSampleApi().device("dev_02");
  const showing = (more: Partial<Device>) => renderSearch(tank, { device: async () => ({ ...device, ...more }) });
  const known = () => [...document.querySelectorAll(".device__know")].map((p) => p.textContent);
  const [north, west] = [{ id: "n", name: "eye-north" }, { id: "w", name: "eye-west" }];

  showing({ status: "stale", unwatchedBy: [north] });
  await screen.findByText(/that eye doesn't look there any more/);
  expect(document.querySelector(".device__now")!.textContent).not.toMatch(/nobody looks/); // once is enough
  expect(known()).toEqual(["It may still be there. Only eye-north saw it, and that eye doesn't look there any more."]);
  cleanup();

  const by = (...names: string[]) => ({ ...device.bindings[0]!, reports: names.map((name) => ({ method: "snmp_neighbors", eye: { id: name, name }, firstSeen: new Date(), lastSeen: new Date() })) });
  showing({ notOurs: true, bindings: [by("gw-office"), { ...by("gw-office", "gw-lab"), ip: "198.51.100.7" }] });
  expect((await screen.findByRole("link", { name: "add its network" })).getAttribute("href")).toBe("/settings/ranges");
  expect(document.querySelector(".device__now")!.textContent).toMatch(/^Here now, seen /); // and not at one of our sites
  expect(known()).toEqual([
    "It's probably not yours. Its address is on the internet, in none of your networks. If it's yours, add its network.",
  ]);
  cleanup();

  const dispute = { ip: "192.0.2.9", space: { id: "a", name: "main" }, hasIt: true, other: { id: "p", name: "printer" }, gateway: false, eye: north, otherEye: west, since: new Date() };
  showing({ disputes: [dispute, dispute] });
  expect((await screen.findByRole("link", { name: "printer" })).getAttribute("href")).toBe("/device/p");
  expect(known()).toEqual(["Two eyes contradict each other. eye-north sees it at 192.0.2.9, and eye-west sees printer there. It's the same with 1 more address."]);
  cleanup();

  showing({ disputes: [{ ...dispute, hasIt: false, other: undefined }] });
  await screen.findByText(/contradict each other/);
  expect(known()[0]).toContain("eye-west says that nothing is there.");
  cleanup();

  showing({ disputes: [{ ...dispute, otherEye: north }] });
  await screen.findByText(/^Two switches or routers/);
  expect(known()).toEqual(["Two switches or routers contradict each other. eye-north reads both. One has it at 192.0.2.9, and the other one sees printer there."]);
  cleanup();

  showing({ disputes: [{ ...dispute, hasIt: false, other: undefined, gateway: true }] });
  await screen.findByText(/virtual gateway/);
  expect(known()[0]).toContain("eye-west sees a virtual gateway there, which several routers share.");
  cleanup();

  const other = { mac: "00:00:5e:00:53:01", eye: north, addresses: 0, last: new Date() };
  const answers = { ...other, how: "answers", where: "192.0.2.0/24", addresses: 40 } as const;
  const repeats = { ...other, how: "repeats", where: "vlan20" } as const;
  showing({ speaksForOthers: [repeats, answers, { ...answers, where: "" }] });
  await screen.findByText("It answers for others.");
  expect(known()).toEqual([
    expect.stringMatching(/^It answers for others\. In a sweep .+, it answered for 40 addresses in 192\.0\.2\.0\/24\. It does the same in 1 more place\.$/),
    expect.stringMatching(/^It repeats what others announce\. eye-north last heard that on vlan20 [^.]+\.$/),
  ]);
  cleanup();

  showing({ searchGap: "details" });
  await screen.findByText("Searches and alerts don't know this device's services and names.");
  cleanup();

  // Usually there's nothing to say.
  showing({});
  await screen.findByRole("heading", { level: 1, name: "tank" });
  expect(known()).toEqual([]);
});

test("the timeline says how a device went from one access point to another", async () => {
  const user = userEvent.setup();
  const hours = (n: number) => new Date(new Date().setHours(20, 0, 0, 0) - 2 * 86_400_000 - n * 3_600_000); // on one day
  const [hall, attic] = [{ id: "a", name: "ap-hall" }, { id: "b", name: "ap-attic" }];
  const port = (name: string) => ({ device: { id: "sw", name: "sw-1" }, port: name });
  const move = { from: port("0/1"), fromVlan: 50, to: port("0/2"), toVlan: 50, roamed: true, fromPoint: hall, toPoint: attic };
  const show = async (moves: Partial<typeof move>[], next?: string) => {
    const entries = moves.map((more, i) => ({ kind: "moved" as const, at: hours(i), move: { ...move, ...more } }));
    renderSearch(`${tank}/timeline`, { timeline: async (_, cursor) => (cursor ? { entries: [] } : { entries, next }) });
    await screen.findAllByText(/Moved|Went along/);
    return [...document.querySelectorAll(".timeline__what")].map((what) => what.textContent);
  };
  expect(await show([{}])).toEqual(["Moved from ap-hall to ap-attic"]);
  expect(screen.getByRole("link", { name: "ap-hall" }).getAttribute("href")).toBe("/device/a");
  cleanup();
  expect(await show([{ toVlan: 30 }])).toEqual(["Moved from ap-hall to ap-attic, in VLAN 30"]);
  cleanup();
  expect(await show([{ toPoint: hall }])).toEqual(["Went along with ap-hall, which was plugged in somewhere else: on 0/2 of sw-1 instead of 0/1 of sw-1"]);
  cleanup();
  expect(await show([{ roamed: false, toPoint: undefined }])).toEqual(["Moved from ap-hall to 0/2 of sw-1, in VLAN 50"]);
  cleanup();
  expect(await show([{ roamed: false, fromPoint: undefined, toPoint: undefined }])).toEqual(["Moved from 0/1 of sw-1 to 0/2 of sw-1, in VLAN 50"]);
  cleanup();
  expect(await show([{ toPoint: undefined }])).toEqual(["Moved from ap-hall to 0/2 of sw-1, in VLAN 50, most likely from one access point to another"]);
  cleanup();

  await show([{}, { fromPoint: attic, toPoint: hall }, {}]);
  const row = screen.getByText(/Moved between/);
  expect(row.textContent).toMatch(/^Moved between ap-hall and ap-attic 3 times, and ended up on ap-attic/);
  await user.click(screen.getByText("When"));
  expect(row.querySelectorAll("details li")).toHaveLength(3);
  cleanup();
  await show([{}, { fromPoint: attic, toPoint: hall }], "more");
  expect(screen.getByText(/Moved between/).textContent).toContain("at least twice");
});

test("the timeline says it if a proxy only passes something on", async () => {
  const at = new Date();
  const worst = [{ id: "CVE-1", severity: "high", epss: 0.9, software: ["nginx 1.24.0"], passedOn: true }];
  const page = { title: "Home", app: "", login: false };
  const entries: TimelineEntry[] = [
    { at, kind: "page_changed", passedOn: true, ip: "192.0.2.10", port: 443, from: page, to: { ...page, title: "Files" } },
    ...(["vulnerable", "exploited", "likely_exploited"] as const).map((kind) => ({ at, kind, worst, total: 1 })),
  ];
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  await screen.findByText(/Files/);
  const lines = [...document.querySelectorAll(".timeline__what")].map((line) => line.textContent);
  expect(lines).toHaveLength(4);
  for (const line of lines) expect(line).toMatch(/passed on by this proxy/i);
});

test("the timeline only names the change a person can see past counters and dates", async () => {
  const entries: TimelineEntry[] = [
    ["Inbox", "(12) Inbox"], ["11:50 AM", "1:10 PM"], ["Dec 24", "Jan 1"],
    ["May", "June"], ["Router (2)", "Login"],
  ].map(([from, to]) => ({
    at: new Date(), ip: "192.0.2.10", kind: "page_changed", port: 80,
    from: { title: from!, app: "", login: false }, to: { title: to!, app: "", login: true },
  }));
  renderSearch(`${tank}/timeline`, { timeline: async () => ({ entries }) });
  await screen.findByText(/Router \(2\)/);
  const lines = [...document.querySelectorAll(".timeline__what")].map((line) => line.textContent);
  expect(lines.filter((line) => line?.includes("changed from"))).toHaveLength(2);
  expect(lines[3]).toContain("“May” to “June”");
});

test("only the service behind a proxy gets the explanation", async () => {
  const device = await createSampleApi().device("dev_02");
  const services = device.services.map((s) => ({ ...s, passedOn: s.port === 443 }));
  renderSearch(`${tank}/services`, { device: async () => ({ ...device, services }) });
  await openService("Port 80, http");
  await openService("Port 443, http");
  expect((await screen.findByText("Passed on by this proxy,")).parentElement?.textContent).toContain("so it may run on another machine.");
});

test("a page that only a name got says which", async () => {
  const device = await createSampleApi().device("dev_02");
  const services = device.services.map((s) => (s.port === 443 ? { ...s, askedAs: "files.example.com", fields: [...s.fields, { filter: "http.host", value: "files.example.com" }] } : s));
  renderSearch(`${tank}/services`, { device: async () => ({ ...device, services }) });
  const name = await screen.findByRole("link", { name: "files.example.com" });
  expect(name.closest("td")?.textContent).toContain("over TLS, as files.example.com");
  expect(decodeURIComponent(name.getAttribute("href")!)).toContain("http.host:files.example.com");
  // It isn't among the facts once more.
  await openService("Port 443, http");
  expect(screen.getAllByText("files.example.com")).toHaveLength(1);
});
