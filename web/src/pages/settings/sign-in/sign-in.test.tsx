import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Code, ConnectError } from "@connectrpc/connect";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

test("says what there is, and what doesn't work", async () => {
  renderSettings("/settings/sign-in");
  expect((await row("Example Login")).textContent).toContain("Set up in the files on this server");
  expect((await row("Fernwood directory")).textContent).toMatch(/Active Directory at dc1\.fernwood\.example, dc2\.fernwood\.example.*14 people sign in through it/);
  expect((await row("Fernwood, with a third server")).textContent).toMatch(/Changes to Fernwood directory, not turned on yet\. Active Directory at .*Passed its test/);
  expect((await row("Old campus")).textContent).toContain("Not tested since it was saved");
});

test("a test shows each step, and stops at what doesn't work", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in");
  await user.click(await screen.findByRole("button", { name: "Test Old campus" }));
  await user.click(screen.getByRole("button", { name: "Test" }));
  await waitFor(async () => expect((await row("Old campus")).textContent).toContain("Failed its test"));
  const steps = within(await row("Old campus")).getAllByRole("listitem");
  expect(steps.map((s) => s.textContent)).toEqual([expect.stringMatching(/^Connect to ldap\.old\.example Doesn't work.*firewall/)]);

  await user.click(screen.getByRole("button", { name: "Test Fernwood, with a third server" }));
  await user.type(screen.getByLabelText("Your username there"), "r.fern");
  await user.type(screen.getByLabelText("Your password there"), "correct horse");
  await user.click(screen.getByRole("button", { name: "Test" }));
  await screen.findByText(/The directory says that this is Robin Fern/);
  // Whatever somebody has to look at comes first. The rest is folded.
  const all = within(await row("Fernwood, with a third server")).getAllByRole("listitem");
  expect(all).toHaveLength(13);
  expect(all[0]!.textContent).toMatch(/^Connect to dc2\.fernwood\.example Warning/);
  const passed = screen.getByText("12 checks passed").closest("details")!;
  expect(passed.open).toBe(false);
  expect(within(passed).queryByText("Warning")).toBeNull();
  expect(passed.textContent).toContain("because of the group IT");
});

test("what a test has shown is gone once the draft is another one", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in");
  const name = "Fernwood, with a third server";
  await user.click(await screen.findByRole("button", { name: `Test ${name}` }));
  await user.click(screen.getByRole("button", { name: "Test" }));
  await screen.findByText("Its name and password are right.");
  await user.click(screen.getByRole("button", { name: `Edit ${name}` }));
  await user.clear(screen.getByLabelText("Where people are"));
  await user.type(screen.getByLabelText("Where people are"), "DC=fernwood,DC=example");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await screen.findByText(`Saved ${name}. Test it now.`);
  await waitFor(async () => expect((await row(name)).textContent).toContain("Not tested since it was saved"));
  expect(within(await row(name)).queryAllByRole("listitem")).toHaveLength(0);
  expect(screen.queryByRole("button", { name: `Turn on ${name}` })).toBeNull();
});

test("adding a directory", async () => {
  const user = userEvent.setup();
  const createSignInDraft = vi.fn(createSampleSettings().createSignInDraft);
  renderSettings("/settings/sign-in", { api: { createSignInDraft } });
  await user.click(await screen.findByRole("button", { name: "Add a directory" }));
  expect(screen.getByLabelText("Short name of the domain")).toBeTruthy();
  await user.click(screen.getByLabelText("OpenLDAP"));
  expect(screen.queryByLabelText("Short name of the domain")).toBeNull();
  await user.type(screen.getByLabelText("Name"), " Lab ");
  await user.type(screen.getByLabelText("Servers"), "ldap1.example.com{Enter}ldap2.example.com:1636");
  await user.selectOptions(screen.getByLabelText("Encryption"), "starttls");
  // What's in a field that nobody sees isn't sent.
  await user.type(screen.getByLabelText("Certificate of the authority"), "left over");
  await user.type(screen.getByLabelText("Service account"), "cn=reader,dc=example,dc=com");
  await user.type(screen.getByLabelText("Its password"), "correct horse");
  await user.type(screen.getByLabelText("Where people are"), "dc=example,dc=com");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await screen.findByText("Saved Lab. Test it now.");
  expect(createSignInDraft).toHaveBeenCalledWith(
    { kind: "openldap", name: "Lab", servers: ["ldap1.example.com", "ldap2.example.com:1636"], startTls: true, ca: "", serviceAccount: "cn=reader,dc=example,dc=com", base: "dc=example,dc=com", domain: "", tries: 3, quietMinutes: 31, groups: [] },
    "correct horse",
  );
});

test("another server takes the password again, and what was typed stays", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in");
  await user.click(await screen.findByRole("button", { name: "Edit Old campus" }));
  await user.clear(screen.getByLabelText("Servers"));
  await user.type(screen.getByLabelText("Servers"), "ldap.new.example");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/enter its password again/i);
  expect(screen.getByLabelText<HTMLTextAreaElement>("Servers").value).toBe("ldap.new.example");
});

test("turning one on, which takes somebody who signed in as a test", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in", { auth: fakeAuth({ signedIn: {} }) });
  // This one was only looked at.
  await user.click(await screen.findByRole("button", { name: "Edit Fernwood directory" }));
  // The form is there right away. Nobody has to look for a second entry.
  const form = within(await screen.findByRole("group", { name: "Edit Fernwood directory" }));
  await waitFor(() => expect(document.activeElement).toBe(form.getByLabelText("Name")));
  await user.click(form.getByRole("button", { name: "Cancel" }));
  expect(screen.getAllByRole("heading", { name: "Fernwood directory" })).toHaveLength(2);
  expect(screen.queryByRole("button", { name: "Turn on Fernwood directory" })).toBeNull();

  await user.click(screen.getByRole("button", { name: "Turn on Fernwood, with a third server" }));
  expect(screen.getByText(/take the place of the ones that are on/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Turn on" }));
  await screen.findByText(/^People can sign in with Fernwood, with a third server now/);
  expect((await row("Fernwood, with a third server")).textContent).toContain("14 people sign in through it");
});

test("turning one off says who's affected, and it can only be removed without people", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in");
  await user.click(await screen.findByRole("button", { name: "Turn off Fernwood directory" }));
  expect(screen.getByText(/^14 people are signed out now/)).toBeTruthy();
  expect(screen.getByText(/made 3 keys and tokens that go on working/)).toBeTruthy();
  // Programs that stop are nothing to decide for somebody.
  expect(screen.getByLabelText<HTMLInputElement>("Have them pause").checked).toBe(false);
  await user.click(screen.getByLabelText("Have them pause"));
  await user.click(screen.getByRole("button", { name: "Turn off" }));
  await screen.findByText("Fernwood directory is off. The keys of its people pause.");
  await user.click(await screen.findByRole("button", { name: "Delete Fernwood directory" }));
  await user.click(screen.getByRole("button", { name: "Delete the directory" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/14 people are still linked/i);
});

test("says when a directory doesn't answer, or refuses the service account", async () => {
  const sample = createSampleSettings();
  const signIn = async () => {
    const all = await sample.signIn();
    return { ...all, directories: [{ ...all.directories[0]!, unaskedSince: new Date(Date.now() - 3 * 3_600_000), waitsUntil: new Date(Date.now() + 20 * 60_000) }] };
  };
  renderSettings("/settings/sign-in", { api: { signIn } });
  const { textContent } = await row("Fernwood directory");
  expect(textContent).toContain("refuses the service account");
  expect(textContent).toMatch(/hasn't been able to ask about everybody for 3 hours\. Whoever is shut out there still gets in here/);
});

test("a group gives a role, and one for administrators only once that's allowed", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createSignInDraft = vi.fn(sample.createSignInDraft);
  renderSettings("/settings/sign-in", { api: { ...sample, createSignInDraft } });
  expect((await row("Fernwood directory")).textContent).toContain("Roles by group: IT (administrator) and Help desk (editor).");
  await user.click(screen.getByRole("button", { name: "Add a directory" }));
  await user.type(screen.getByLabelText("Name"), "New");
  await user.type(screen.getByLabelText("Servers"), "dc.example.com");
  await user.type(screen.getByLabelText("Service account"), "cn=p,dc=example,dc=com");
  await user.type(screen.getByLabelText("Its password"), "secret");
  await user.type(screen.getByLabelText("Where people are"), "dc=example,dc=com");
  await user.click(screen.getByRole("button", { name: "Add a group" }));
  expect(document.activeElement).toBe(screen.getByLabelText("Whoever is in"));
  await user.keyboard("Staff");
  expect(screen.queryByLabelText("Allow that")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Add a group" }));
  const admins = within(screen.getByRole("group", { name: "A new group" }));
  await user.type(admins.getByLabelText("Whoever is in"), "Admins");
  await user.selectOptions(within(screen.getByRole("group", { name: "Admins" })).getByLabelText("is"), "an administrator");
  expect(screen.getByLabelText<HTMLInputElement>("Allow that").checked).toBe(false);
  await user.click(screen.getByRole("button", { name: "Add a group" }));
  await user.click(within(screen.getByRole("group", { name: "A new group" })).getByRole("button", { name: "Remove" }));
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await screen.findByText(/^Saved New/);
  expect(createSignInDraft.mock.calls[0]![0].groups).toEqual([
    { id: undefined, name: "Staff", role: "viewer", administrators: false },
    { id: undefined, name: "Admins", role: "admin", administrators: false },
  ]);
  expect((await row("New")).textContent).toContain("Not turned on yet. Active Directory");
});

test("another name for a group means another group, and another role doesn't", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const updateSignInDraft = vi.fn(sample.updateSignInDraft);
  renderSettings("/settings/sign-in", { api: { ...sample, updateSignInDraft } });
  await user.click(await screen.findByRole("button", { name: "Edit Fernwood, with a third server" }));
  await user.selectOptions(within(screen.getByRole("group", { name: "Help desk" })).getByLabelText("is"), "a viewer");
  await user.type(within(screen.getByRole("group", { name: "IT" })).getByLabelText("Whoever is in"), " staff");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await waitFor(() => expect(updateSignInDraft).toHaveBeenCalled());
  expect(updateSignInDraft.mock.calls[0]![2].groups).toEqual([
    { id: undefined, name: "IT staff", role: "admin", administrators: true },
    { id: "S-1-5-21-1-2-3-1105", name: "Help desk", role: "viewer", administrators: false },
  ]);
});

test("before a draft is on, it says which groups give what, and who loses something", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let more = {};
  const signIn = async () => {
    const all = await sample.signIn();
    return { ...all, drafts: all.drafts.map((d) => (d.id === "draft_1" ? { ...d, ...more } : d)) };
  };
  const turnOn = async () => user.click(await screen.findByRole("button", { name: "Turn on Fernwood, with a third server" }));
  renderSettings("/settings/sign-in", { auth: fakeAuth({ signedIn: {} }), api: { ...sample, signIn } });
  expect((await row("Fernwood, with a third server")).textContent).toContain("Roles by group: IT (administrator) and Help desk (editor).");
  await turnOn();
  expect(screen.getByText(/^14 people have their role by group\./).textContent).toMatch(/within half an hour, and whoever is in none of them is out/);
  expect(screen.queryByText(/become viewers/)).toBeNull();
  cleanup();

  more = { loseAdmin: 3, youLoseAdmin: true, settings: { ...(await sample.signIn()).drafts[0]!.settings, name: "Fernwood, with a third server", groups: [] } };
  renderSettings("/settings/sign-in", { auth: fakeAuth({ signedIn: {} }), api: { ...sample, signIn } });
  await turnOn();
  expect(screen.getByText(/^3 administrators become viewers right away, and so do you\./).textContent).toContain("keys and tokens pause");
  expect(screen.queryByText(/their role by group/)).toBeNull();
});

test("what few people change is folded, unless somebody has, or it's wrong", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const updateSignInDraft = vi.fn(async () => Promise.reject(new ConnectError("a certificate in this isn't complete; copy it again", Code.InvalidArgument)));
  renderSettings("/settings/sign-in", { api: { ...sample, updateSignInDraft } });
  const fold = () => screen.getByText(/^Certificate/, { selector: "summary" }).closest("details")!;
  // This one has the short name of its domain.
  await user.click(await screen.findByRole("button", { name: "Edit Fernwood, with a third server" }));
  expect(fold().open).toBe(true);
  expect(within(fold()).getByLabelText<HTMLInputElement>("Short name of the domain").value).toBe("FERNWOOD");
  await user.click(screen.getByRole("button", { name: "Cancel" }));

  await user.click(screen.getByRole("button", { name: "Edit Old campus" }));
  expect(fold().open).toBe(false);
  expect(within(fold()).getByText("Then wait this many minutes")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/certificate/i);
  expect(fold().open).toBe(true);
});

test.each(["Fernwood, with a third server", "Partner login"])("a refresh cannot give the old groups of %s a new revision", async (name) => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const draft = (await sample.signIn()).drafts.find((d) => d.settings.name === name)!;
  let drafts = [draft];
  const signIn = async () => ({ ...(await sample.signIn()), directories: [], fromFiles: undefined, drafts });
  const updateSignInDraft = vi.fn<typeof sample.updateSignInDraft>().mockRejectedValue(new ConnectError("somebody changed the draft", Code.Aborted));
  const page = renderSettings("/settings/sign-in", { api: { signIn, updateSignInDraft } });
  await user.click(await screen.findByRole("button", { name: `Edit ${name}` }));
  const field = screen.getByLabelText<HTMLInputElement>("Name");
  await user.type(field, " revised");
  drafts = [{ ...draft, revision: draft.revision + 1, settings: { ...draft.settings, groups: [] } }];
  await page.refresh();
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await waitFor(() => expect(updateSignInDraft).toHaveBeenCalled());
  expect(updateSignInDraft.mock.calls[0]![1]).toBe(draft.revision);
  // It says what's different, and another press saves this one anyway.
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  expect(screen.getByRole("alert").textContent).toContain("Roles by groupNone");
  await user.click(anyway);
  await waitFor(() => expect(updateSignInDraft).toHaveBeenCalledTimes(2));
  const [first, second] = updateSignInDraft.mock.calls;
  expect(second).toEqual(first!.with(1, draft.revision + 1));
  drafts = [];
  await page.refresh();
  expect(field.isConnected && field.value).toBe(`${name} revised`);
});

test.each([
  ["Test Fernwood, with a third server", "Test", "testSignInDraft"],
  ["Turn on Fernwood, with a third server", "Turn on", "turnOnDirectory"],
  ["Delete Fernwood, with a third server", "Delete the draft", "deleteSignInDraft"],
  ["Test Partner login", "Test", "testSignInDraft"],
] as const)("%s goes with the draft that it was opened for, also after a refresh", async (open, press, call) => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let theirs = false;
  const signIn = async () => {
    const all = await sample.signIn();
    return { ...all, drafts: all.drafts.map((d) => (theirs ? { ...d, revision: d.revision + 1, settings: { ...d.settings, ...(d.settings.kind === "oidc" ? { issuer: "https://theirs.example.com" } : { servers: ["theirs.example.com"] }) } } : d) as typeof d) };
  };
  const asked = vi.fn((..._args: unknown[]) => Promise.reject(new ConnectError("somebody has changed this draft in the meantime; look at it again", Code.Aborted)));
  const page = renderSettings("/settings/sign-in", { api: { ...sample, signIn, [call]: asked } });
  const name = open.replace(/^(Test|Turn on|Delete) /, "");
  const draft = (await sample.signIn()).drafts.find((d) => d.settings.name === name)!;
  await user.click(await screen.findByRole("button", { name: open }));
  const password = screen.queryByLabelText("Your password there");
  if (password) {
    await user.type(screen.getByLabelText("Your username there"), "sam");
    await user.type(password, "correct horse");
  }
  theirs = true;
  await page.refresh();
  const form = screen.getAllByRole("button", { name: press }).find((b) => b.getAttribute("type") === "submit")!;
  await user.click(form);
  await waitFor(() => expect(asked).toHaveBeenCalledTimes(1));
  expect(asked.mock.calls[0]!.slice(0, 2)).toEqual([draft.id, draft.revision]);
  // It's no offer to go on with something else. Somebody has to look at it again.
  expect((await screen.findByRole("alert")).textContent).toMatch(/look at it again/);
  expect(screen.queryByRole("button", { name: "Save mine anyway" })).toBeNull();
});

test("one that nobody signs in through can be deleted while it's on", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const all = await sample.signIn();
  const without = (...names: string[]) => async () => ({ ...all, directories: all.directories.map((d) => (names.includes(d.settings.name) ? { ...d, people: 0 } : d)) });
  // The same goes for a provider.
  renderSettings("/settings/sign-in", { api: { ...sample, signIn: without("Fernwood ID") } });
  expect(await screen.findByRole("button", { name: "Delete Fernwood ID" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Turn off Fernwood ID" })).toBeTruthy();
  cleanup();
  const signIn = without("Fernwood directory");
  const removeDirectory = vi.fn(async () => {});
  renderSettings("/settings/sign-in", { api: { ...sample, signIn, removeDirectory } });
  expect(await screen.findByRole("button", { name: "Turn off Fernwood directory" })).toBeTruthy();
  // People are linked to this one.
  expect(screen.queryByRole("button", { name: "Delete Fernwood ID" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Delete Fernwood directory" }));
  await user.click(screen.getByRole("button", { name: "Delete the directory" }));
  await screen.findByText("Deleted Fernwood directory.");
  expect(removeDirectory).toHaveBeenCalledOnce();
});
