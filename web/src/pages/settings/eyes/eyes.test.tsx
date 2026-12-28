import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { Eye } from "../data/types";
import { renderSettings } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

describe("the list", () => {
  test("says how each eye is doing, in words", async () => {
    renderSettings("/settings/eyes");
    const office = await row("eye-office");
    expect(office.querySelector("p")!.textContent).toBe("Online at Office");
    expect(within(office).getByText("3 ranges assigned")).toBeTruthy();
    expect((await row("eye-warehouse")).textContent).toContain("the anchor 203.0.113.1 doesn't answer");
    expect((await row("eye-lab")).textContent).toContain("It hasn't been heard from for 3 hours.");
    expect(screen.queryByText(/^Heard from/)).toBeNull(); // it's said by then
    expect(screen.getByText("Revoked eyes (1)")).toBeTruthy();
  });

  test("distinguishes assigned ranges from reports and keeps the saved text", async () => {
    const user = userEvent.setup();
    const eye = await createSampleSettings().eye("eye_eye-warehouse");
    const clause = "the device doesn't let these credentials read it";
    const prefix = "snmp_fdb of ExampleSwitch fails: ";
    const clipped = prefix + Array(46).fill(clause).join("; ").slice(0, 500) + "...";
    const sweeps = Array.from({ length: 27 }, (_, i) => `ip_sweep fails: 192.0.2.${i + 1} didn't answer before the sweep, so the range wasn't swept`);
    const different = prefix + [...Array(9).fill(clause), "a different problem", clause].join("; ");
    const other = "ip_sweep fails: interface missing";
    const problems = [clipped, ...sweeps, different, other];
    renderSettings("/settings/eyes", { api: { eyes: async () => [{ ...eye, ranges: 81, problems }] } });
    const entry = await row(eye.name);
    expect(entry.querySelector("p")!.textContent).toBe("Problem reported at Warehouse");
    expect(within(entry).getByText("81 ranges assigned")).toBeTruthy();
    for (const text of [prefix + clause, sweeps[0]!, different, other]) {
      expect(within(entry).getByText(text).closest("details")).toBeNull();
    }
    const details = [...entry.querySelectorAll("details")];
    expect(details).toHaveLength(2);
    expect(details[1]!.querySelector("summary")!.textContent).toContain("26 more IP sweep reports");
    for (const d of details) {
      expect(d.open).toBe(false);
      await user.click(d.querySelector("summary")!);
      expect(d.open).toBe(true);
    }
    expect(details.flatMap((d) => [...d.querySelectorAll("p")].map((p) => p.textContent))).toEqual([clipped, ...sweeps.slice(1)]);
  });

  test("keeps separate saved reports for different devices and all copies of a repeated warning", async () => {
    const eye = await createSampleSettings().eye("eye_eye-warehouse");
    const reports = ["First", "Second"].map((name) => `snmp_fdb of ${name} fails: ` + Array(60).fill("not available").join("; "));
    const problems = [...reports, "missing", "missing"];
    renderSettings("/settings/eyes/eye_eye-warehouse", { api: { eye: async () => ({ ...eye, problems }) } });
    const list = await screen.findByRole("list", { name: "Problems" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(3);
    expect([...list.querySelectorAll("details p")].map((p) => p.textContent)).toEqual([...reports, "missing"]);
    expect(within(list).getByText("1 more identical report")).toBeTruthy();
  });

  test("leads to the first eye when there's none", async () => {
    renderSettings("/settings/eyes", { api: createSampleSettings({ empty: true }) });
    expect((await screen.findByRole("link", { name: "Add the first eye" })).getAttribute("href")).toBe("/settings/eyes/add");
  });

  test("shows tokens that nobody has used, and revokes them", async () => {
    const user = userEvent.setup();
    const api = createSampleSettings({ enrollAfter: 1e9 });
    await api.createToken({ siteId: "site_office" });
    renderSettings("/settings/eyes", { api });
    await user.click(await screen.findByRole("button", { name: "Revoke A new eye at Office" }));
    await user.click(screen.getByRole("button", { name: "Revoke the token" }));
    await waitFor(() => expect(screen.queryByText("Unused tokens")).toBeNull());
    expect(await api.tokens()).toEqual([]);
  });

  test("text that eyes report is only text", async () => {
    const [eye] = await createSampleSettings().eyes();
    const evil: Eye = { ...eye!, name: "<b>eye</b>\u202e", state: "degraded", problems: ["<img src=x onerror=alert(1)>\u200b"] };
    renderSettings("/settings/eyes", { api: { eyes: async () => [evil] } });
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(document.querySelector("main img, main b")).toBeNull();
    expect(document.body.textContent).not.toMatch(/[\u202e\u200b]/);
  });
});

describe("adding an eye", () => {
  test("shows the exact commands, and notices when the eye arrives", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings({ enrollAfter: 1e9 });
    const before = await sample.eyes();
    let there = before;
    renderSettings("/settings/eyes/add", { api: { ...sample, eyes: async () => there } });
    await user.selectOptions(await screen.findByLabelText("Where the host is"), "Warehouse");
    await user.type(screen.getByLabelText("What to call the eye"), "front door's eye");
    await user.type(screen.getByLabelText("VLAN interfaces to look at"), "vlan10, vlan20");
    await user.click(screen.getByRole("button", { name: "Show me the commands" }));

    const command = async (name: string) => (await screen.findByRole("group", { name })).querySelector("code")!.textContent;
    expect(await command("The command that installs the guard")).toBe("sudo ./install.sh --vlan vlan10 --vlan vlan20");
    const enroll = await command("The command that enrolls the eye");
    expect(await command("The commands that get the files")).toContain("docker cp eye-host:/eye-host ~/");
    expect(enroll).toContain("--server https://panoptes.example:8444");
    expect(enroll).toMatch(/^echo panoptes1_\S+ \| .*--token - /s);
    expect(enroll).toContain(`--name 'front door'\\''s eye'`);
    expect(screen.getByText("Waiting for the eye to enroll…")).toBeTruthy();

    const eye: Eye = { ...before[0]!, id: "eye_9", name: "front door's eye", site: { id: "site_warehouse", name: "Warehouse" }, state: "waiting", problems: [] };
    there = [...before, eye];
    await screen.findByText(/has enrolled\. Waiting for it to start/, {}, { timeout: 5000 });
    // What's left to do stays there, and the token that's used up doesn't.
    expect(await command("The command that starts the eye")).toBe("docker compose -f eye.yaml --profile eye up -d");
    expect(screen.queryByRole("group", { name: "The command that enrolls the eye" })).toBeNull();
    there = [...before, { ...eye, state: "online" }];
    const link = await screen.findByRole("link", { name: "Tell it what to scan" }, { timeout: 5000 });
    expect(link.getAttribute("href")).toBe("/settings/ranges/add?eye=eye_9");
    expect(screen.getByText("front door's eye").closest("p")!.textContent).toBe("front door's eye is up.");
  }, 15_000);

  test("another site's new eye isn't mistaken for this one", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings({ enrollAfter: 1e9 });
    const before = await sample.eyes();
    let there = before;
    renderSettings("/settings/eyes/add", { api: { ...sample, eyes: vi.fn(async () => there) } });
    await user.selectOptions(await screen.findByLabelText("Where the host is"), "Warehouse");
    await user.type(screen.getByLabelText("What to call the eye"), "x");
    there = before;
    await user.click(screen.getByRole("button", { name: "Show me the commands" }));
    await screen.findByText("Waiting for the eye to enroll…");
    there = [...before, { ...before[0]!, id: "eye_9", site: { id: "site_lab", name: "Lab" }, state: "online" }];
    await new Promise((later) => setTimeout(later, 3500));
    expect(screen.getByText("Waiting for the eye to enroll…")).toBeTruthy();
  }, 15_000);

  test("whoever has just added a site finds it chosen", async () => {
    renderSettings("/settings/eyes/add?site=site_warehouse");
    const where = await screen.findByLabelText<HTMLSelectElement>("Where the host is");
    expect(where.selectedOptions[0]!.textContent).toBe("Warehouse");
  });

  test("a name that no interface can have is pointed out before a token is made", async () => {
    const user = userEvent.setup();
    const createToken = vi.fn(createSampleSettings().createToken);
    renderSettings("/settings/eyes/add", { api: { createToken } });
    await user.type(await screen.findByLabelText("What to call the eye"), "x");
    await user.type(screen.getByLabelText("VLAN interfaces to look at"), "vlan10 $(id)");
    await user.click(screen.getByRole("button", { name: "Show me the commands" }));
    expect((await screen.findByRole("alert")).textContent).toBe("“$(id)” can't be the name of an interface.");
    expect(document.activeElement).toBe(screen.getByLabelText("VLAN interfaces to look at"));
    expect(createToken).not.toHaveBeenCalled();
  });

  test("an expired token can be replaced", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings({ enrollAfter: 1e9 });
    renderSettings("/settings/eyes/add", {
      api: {
        ...sample,
        async createToken(who) {
          const created = await sample.createToken(who);
          return { ...created, token: { ...created.token, expires: new Date(0) } };
        },
      },
    });
    await user.type(await screen.findByLabelText("What to call the eye"), "x{Enter}");
    await screen.findByText("The token has expired, and no eye used it.");
    await user.click(screen.getByRole("button", { name: "Make another token" }));
    expect(screen.getByLabelText("What to call the eye")).toBeTruthy();
  });

  test("a server that doesn't know its address says what to put there", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings({ enrollAfter: 1e9 });
    renderSettings("/settings/eyes/add", { api: { ...sample, createToken: async (who) => ({ ...(await sample.createToken(who)), serverUrl: "" }) } });
    await user.type(await screen.findByLabelText("What to call the eye"), "x{Enter}");
    await screen.findByText(/^Put the server's address in place of/);
  });

  test("without a site, it leads to adding one", async () => {
    renderSettings("/settings/eyes/add", { api: createSampleSettings({ empty: true }) });
    expect((await screen.findByRole("link", { name: "Add a site" })).getAttribute("href")).toBe("/settings/sites/add");
  });
});

describe("one eye", () => {
  test("a scheduled check needs a result before it can say Fine", async () => {
    const eye = await createSampleSettings().eye("eye_eye-warehouse");
    const check = { method: "ip_sweep", interface: "", intervalMinutes: 30, state: "ok", message: "", running: false, egress: "" } as const;
    const collectors = [
      check,
      { ...check, running: true },
      { ...check, lastFinished: new Date() },
      { ...check, intervalMinutes: 0, state: "disabled" as const },
      { ...check, state: "error" as const, message: "No reply" },
      { ...check, state: "warning" as const, message: "Late" },
      { ...check, intervalMinutes: 0, method: "mdns", interface: "lan" },
    ];
    renderSettings("/settings/eyes/eye_eye-warehouse", { api: { eye: async () => ({ ...eye, status: { ...eye.status!, collectors } }) } });
    const table = await screen.findByRole("table", { name: "What it collects" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((r) => r.lastElementChild!.textContent)).toEqual([
      "Fine", "No result yet", "No result yet", "Fine", "Off", "Doesn't work: No reply", "Needs a look: Late",
    ]);
    expect(rows[2]!.textContent).toContain("Running now");
  });

  test("keeps checks on different devices separate, including older reports with no target", async () => {
    const eye = await createSampleSettings().eye("eye_eye-warehouse");
    const check = { method: "snmp_fdb", interface: "", intervalMinutes: 0, state: "ok", message: "", running: false, egress: "" } as const;
    const collectors = [
      { ...check, device: { id: "s1", name: "First" }, state: "error" as const, message: "refused; refused" },
      { ...check, device: { id: "s2", name: "Second" } },
      { ...check, device: { id: "s3", name: "s3" } },
      check, check,
    ];
    const errors = vi.spyOn(console, "error");
    try {
      renderSettings("/settings/eyes/eye_eye-warehouse", { api: { eye: async () => ({ ...eye, status: { ...eye.status!, collectors } }) } });
      const rows = within(await screen.findByRole("table", { name: "What it collects" })).getAllByRole("row").slice(1);
      expect(rows.map((r) => r.querySelector("td")!.textContent)).toEqual(["First", "Second", "A device without a name", "Unknown", "Unknown"]);
      expect(within(rows[0]!).getByText("refused").closest("details")).toBeNull();
      expect(rows[0]!.querySelector("details p")!.textContent).toBe("refused; refused");
      expect(errors.mock.calls.flat().join(" ")).not.toMatch(/same key/);
    } finally {
      errors.mockRestore();
    }
  });

  test("has its problems, its ranges, its collectors and its host", async () => {
    renderSettings("/settings/eyes/eye_eye-warehouse");
    await screen.findByRole("heading", { level: 1, name: "eye-warehouse" });
    expect(within(screen.getByRole("list", { name: "Problems" })).getAllByRole("listitem")).toHaveLength(1);
    const scans = within(await screen.findByRole("region", { name: "What it scans" }));
    expect(await scans.findByRole("heading", { name: "203.0.113.0/25" })).toBeTruthy();
    // The page is about this eye at this site, and has a table of how often it does what.
    expect(scans.queryByText(/eye-warehouse|every \d+|Devices there are at/)).toBeNull();
    expect(scans.getByRole("heading", { name: "203.0.113.0/25" }).closest("li")!.textContent).toContain("Through a router, in the address space main. See who has which address");
    const table = screen.getByRole("table", { name: "What it collects" });
    const sweep = within(table).getByRole("rowheader", { name: "IP sweep" }).closest("tr")!;
    expect(sweep.textContent).toMatch(/through eth0Every 30 minutes.*Doesn't work: the anchor/);
    // What only listens and works is one row for each interface.
    const listening = within(table).getByRole("rowheader", { name: /^Listening for/ });
    expect(listening.textContent).toBe("Listening for ARP, DHCP, DHCPv6, mDNS, SSDP, and NetBIOS");
    const host = screen.getByRole("region", { name: "Its host" });
    expect(host.textContent).toContain("2 seconds behind the server's");
    expect(host.textContent).toContain("214 reports, 1.3 MB of the 537 MB that it keeps");
  });

  test("says who speaks for others there, if anybody does", async () => {
    const eye = await createSampleSettings().eye("eye_eye-office");
    const [router] = eye.speaksForOthers;
    const stranger = { ...router!, how: "repeats", device: undefined, mac: "00:00:5e:00:53:99", where: "vlan20" } as const;
    renderSettings("/settings/eyes/eye_eye-office", { api: { eye: async () => ({ ...eye, speaksForOthers: [router!, stranger] }) } });
    const rows = within(await screen.findByRole("table", { name: "Who speaks for others" })).getAllByRole("row").slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringMatching(/^gw-officeAnswers for 24 addresses in 192\.0\.2\.0\/24/),
      expect.stringMatching(/^00:00:5e:00:53:99Repeats what others announce on vlan20/),
    ]);
    expect(within(rows[0]!).getByRole("link", { name: "gw-office" }).getAttribute("href")).toBe("/device/dev_01");
  });

  test("what one that's offline said last isn't told as if it were now", async () => {
    renderSettings("/settings/eyes/eye_eye-lab");
    expect(await screen.findByRole("heading", { name: "How that went" })).toBeTruthy();
    expect(screen.getByText(/is what it said/).textContent).toBe("This, and what's below, is what it said 3 hours ago.");
    const table = screen.getByRole("table", { name: "What it collects" });
    expect(within(table).getByRole("columnheader", { name: "How it went" })).toBeTruthy();
    expect(table.textContent).not.toContain("minutes ago");
  });

  test("without its guard, it says that nothing is collected", async () => {
    const sample = createSampleSettings();
    const eye = await sample.eye("eye_eye-office");
    const guard = { ...eye.status!.guard, state: "missing" };
    renderSettings("/settings/eyes/eye_eye-office", { api: { eye: async () => ({ ...eye, status: { ...eye.status!, guard } }) } });
    expect((await screen.findByRole("region", { name: "Its host" })).textContent).toContain("Nothing is collected without it");
  });

  test("collects right away when asked, or says that it doesn't answer", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/eyes/eye_eye-office");
    await user.click(await screen.findByRole("button", { name: "Collect now eye-office" }));
    await screen.findByText("eye-office started 3 runs.");
  });

  test("a failed command is an alert", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/eyes/eye_eye-lab");
    await user.click(await screen.findByRole("button", { name: "Collect now eye-lab" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Eye-lab doesn't answer.");
  });

  test("can be renamed and moved", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/eyes/eye_eye-office");
    await user.click(await screen.findByRole("button", { name: "Edit eye-office" }));
    const name = screen.getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "eye-hq");
    await user.selectOptions(screen.getByLabelText("Site"), "Lab");
    await user.click(screen.getByRole("button", { name: "Save the eye" }));
    await screen.findByRole("heading", { level: 1, name: "eye-hq" });
    expect(screen.getByText(/^Online at/).textContent).toContain("Lab");
  });

  test("revoking one without logins says nothing of them", async () => {
    renderSettings("/settings/eyes/eye_eye-lab");
    await userEvent.click(await screen.findByRole("button", { name: "Revoke eye-lab" }));
    expect(screen.getByText(/is shut out/).textContent).not.toMatch(/login/);
  });

  test("revoking it takes a second step, and it can be let back in", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings({ enrollAfter: 1e9 });
    renderSettings("/settings/eyes/eye_eye-office", { api: sample });
    await user.click(await screen.findByRole("button", { name: "Revoke eye-office" }));
    expect(screen.getByText(/its 3 ranges any more\. It had the logins of 12 switches\.$/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Revoke the eye" }));
    await user.click(await screen.findByRole("button", { name: "Let it back in eye-office" }));
    await user.click(screen.getByRole("button", { name: "Make a token" }));
    const command = (await screen.findByRole("group", { name: "The command that enrolls the eye" })).textContent;
    expect(command).toContain("--replace");
    expect(command).not.toContain("--name");
    // One that's running refuses to enroll again.
    const commands = screen.getAllByRole("group", { name: /^The command that/ }).map((group) => group.querySelector("code")!.textContent.split(" \\")[0]!.replace(/^echo \S+ \| /, ""));
    expect(commands).toEqual([
      "docker compose -f eye.yaml --profile eye stop",
      "docker compose -f eye.yaml run --rm -T eye enroll",
      "docker compose -f eye.yaml --profile eye up -d",
    ]);
  });

  test("one that isn't there says so", async () => {
    renderSettings("/settings/eyes/nope", {
      api: { eye: () => Promise.reject(new ConnectError("there's no such eye", Code.NotFound)) },
    });
    expect((await screen.findByRole("alert")).textContent).toContain("There's no such eye.");
  });

  test("revoking an eye keeps an open edit form or range form with what was typed", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    let revoked = false;
    const eye = async (id: string) => {
      const e = await sample.eye(id);
      return revoked ? { ...e, state: "revoked" as const, revoked: new Date() } : e;
    };
    const updateEye = vi.fn(() => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)));
    renderSettings("/settings/eyes/eye_eye-office", { api: { ...sample, eye, updateEye } });
    await user.click(await screen.findByRole("button", { name: "Edit eye-office" }));
    const name = screen.getByLabelText<HTMLInputElement>("Name");
    await user.clear(name);
    await user.type(name, "eye-office-mine");
    // Open a range edit form on the same eye too.
    const rangeEdit = (await screen.findAllByRole("button", { name: /^Edit / })).find((b) => b.getAttribute("aria-label") !== "Edit eye-office" && b.textContent !== "Edit eye-office")!;
    await user.click(rangeEdit);
    revoked = true;
    // Submitting triggers a settings refetch via useChange on Aborted; both open forms stay mounted.
    await user.click(screen.getByRole("button", { name: "Save the eye" }));
    await screen.findByText(/^Revoked at/);
    expect(name.isConnected).toBe(true);
    expect(name.value).toBe("eye-office-mine");
    expect(screen.getByRole("button", { name: "Save the range" })).toBeTruthy();
    // The range's form says that its eye is gone. The other one says what has changed.
    expect(screen.getAllByText(/^This is gone now/)).toHaveLength(1);
    // Once they're closed, they're gone.
    for (const cancel of screen.getAllByRole("button", { name: "Cancel" })) await user.click(cancel);
    expect(screen.queryByRole("button", { name: "Edit eye-office" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "What it scans" })).toBeNull();
  });

  test("letting a revoked eye back in isn't editing it", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    const eye = async (id: string) => ({ ...(await sample.eye(id)), state: "revoked" as const, revoked: new Date() });
    renderSettings("/settings/eyes/eye_eye-office", { api: { ...sample, eye } });
    await user.click(await screen.findByRole("button", { name: "Let it back in eye-office" }));
    expect(await screen.findByRole("button", { name: "Make a token" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Edit eye-office" })).toBeNull();
    expect(screen.queryByText(/^This is gone now/)).toBeNull();
  });
});
