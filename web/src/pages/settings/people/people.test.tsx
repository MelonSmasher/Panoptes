import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import type { Role } from "../../../auth/auth";
import { fakeAuth } from "../../../test/render";
import { createSampleSettings } from "../data/sample";
import type { User, UserAccess } from "../data/types";
import { renderSettings } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

test("lists everyone, with what they are and when they were last there", async () => {
  renderSettings("/settings/people");
  expect((await row("robin")).textContent).toMatch(/Editor.*Added 7 months ago, last signed in 3 days ago/);
  expect((await row("kit@example.com")).textContent).toContain("never signed in");
  expect((await row("lee")).textContent).toContain("Administrator, disabled");
});

test("the owner can't be changed, and it says who can", async () => {
  renderSettings("/settings/people");
  const owner = await row("sam");
  expect(owner.textContent).toContain("Administrator, and the owner. That's you");
  expect(owner.textContent).toContain("run panoptes owner-password on the server");
  expect(within(owner).queryByRole("button")).toBeNull();
  expect(within(owner).getByRole("link", { name: "your account" }).getAttribute("href")).toBe("/settings/account");
  expect(screen.queryByText(/^Nobody is the owner/)).toBeNull();
});

/** What the page shows without an owner, and what it asks the server for. */
async function withoutAnOwner(change: Partial<User> = {}) {
  const sample = createSampleSettings();
  let users = (await sample.users()).map((u) => ({ ...u, owner: false, ...(u.username === "sam" ? change : {}) }));
  const becomeOwner = vi.fn(async () => {
    users = users.map((u) => (u.username === "sam" ? { ...u, owner: true, link: undefined } : u));
    return users.find((u) => u.owner)!;
  });
  renderSettings("/settings/people", { api: { ...sample, users: async () => users, becomeOwner } });
  await screen.findByText("Nobody is the owner, so any administrator can shut out all others.");
  return becomeOwner;
}

test("without an owner, an administrator can become it", async () => {
  const user = userEvent.setup();
  const becomeOwner = await withoutAnOwner();
  await user.click(screen.getByRole("button", { name: "Become the owner" }));
  const form = within(screen.getByRole("group", { name: "Become the owner" }));
  expect(form.getByText(/^No other administrator can disable you then/)).toBeTruthy();
  // They have a password, and keep it.
  expect(form.queryByLabelText("Your password here")).toBeNull();
  await user.click(form.getByRole("button", { name: "Become the owner" }));
  await screen.findByText("You're the owner now.");
  expect(becomeOwner).toHaveBeenCalledWith(undefined);
  expect(screen.queryByText(/^Nobody is the owner/)).toBeNull();
  expect((await row("sam")).textContent).toContain("Administrator, and the owner");
});

test("somebody without a password chooses one to become the owner", async () => {
  const user = userEvent.setup();
  const becomeOwner = await withoutAnOwner({ link: { issuer: "https://login.example.com", since: new Date() } });
  await user.click(screen.getByRole("button", { name: "Become the owner" }));
  const form = within(screen.getByRole("group", { name: "Become the owner" }));
  expect(form.getByText(/^From then on/).textContent).toBe("From then on, you sign in with this password, and not through login.example.com.");
  await user.type(form.getByLabelText("Your password here"), "correct horse battery{Enter}");
  await screen.findByText("You're the owner now.");
  expect(becomeOwner).toHaveBeenCalledWith("correct horse battery");
});

test("whoever is an administrator by group can't become the owner", async () => {
  await withoutAnOwner({ roleByGroup: true });
  expect(screen.queryByRole("button", { name: "Become the owner" })).toBeNull();
});

test("without an owner, everything else on the list is as before", async () => {
  await withoutAnOwner();
  // They can still change their own role, and nothing else that would shut them out.
  expect(within(await row("sam")).getAllByRole("button").map((b) => b.textContent)).toEqual(["Change role sam"]);
});

test("another role counts right away", async () => {
  const user = userEvent.setup();
  const setUserRole = vi.fn(createSampleSettings().setUserRole);
  renderSettings("/settings/people", { api: { setUserRole } });
  await user.click(await screen.findByRole("button", { name: "Change role robin" }));
  const form = within(screen.getByRole("group", { name: "Change role robin" }));
  expect(form.getByLabelText<HTMLInputElement>("Editor").checked).toBe(true);
  await user.click(form.getByLabelText("Viewer"));
  expect(form.getByText(/^Sees everything but the settings/)).toBeTruthy();
  // Whoever wasn't an administrator can't have made any keys.
  expect(form.queryByText(/made/)).toBeNull();
  await user.click(form.getByRole("button", { name: "Change the role" }));
  await screen.findByText("robin is a viewer now.");
  expect(setUserRole).toHaveBeenCalledWith("user_robin", "viewer", [], undefined);
});

describe("what somebody made", () => {
  test("goes on working unless it's chosen, and nothing is chosen in advance", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    const disableUser = vi.fn(sample.disableUser);
    renderSettings("/settings/people", { api: { ...sample, disableUser } });
    await user.click(await screen.findByRole("button", { name: "Disable ash" }));
    const made = within(await screen.findByRole("group", { name: "Revoke what they made, for good" }));
    expect(made.getAllByRole<HTMLInputElement>("checkbox").map((c) => c.checked)).toEqual([false, false, false]);
    const about = made.getAllByRole("checkbox").map((c) => document.getElementById(c.getAttribute("aria-describedby")!)!.textContent);
    // It has been a moment since the sample was made, so it can be a little less than 21 hours.
    expect(about).toEqual(["Last used 3 minutes ago, made 4 months ago", "Never used, made 12 days ago", expect.stringMatching(/^Made 3 hours ago, expires in 2[01] hours$/)]);
    await user.click(made.getByLabelText("Lookup key Log enrichment"));
    await user.click(screen.getByRole("button", { name: "Disable the account" }));
    await screen.findByText("ash can't sign in any more. What they made still works: lookup key Perimeter firewall and token for an eye (Warehouse).");
    expect(disableUser).toHaveBeenCalledWith("user_ash", ["key_2"]);
  });

  test("is asked about when an administrator becomes something else", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/people");
    await user.click(await screen.findByRole("button", { name: "Change role ash" }));
    expect(screen.queryByText(/what they made/)).toBeNull();
    await user.click(screen.getByLabelText("Editor"));
    expect(await screen.findByRole("group", { name: "Revoke what they made, for good" })).toBeTruthy();
  });

  test("can be nothing", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/people");
    await user.click(await screen.findByRole("button", { name: "Disable robin" }));
    expect(await screen.findByText("They haven't made a key or a token that still works.")).toBeTruthy();
  });
});

test("whoever gives up the settings doesn't see them any more", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const users = (await sample.users()).map((u) => ({ ...u, owner: false }));
  const auth = fakeAuth({ signedIn: {} });
  let role: Role = "admin";
  const state = async () => ({ setupNeeded: false, session: { username: "sam", role, organization: "Fernwood", owner: false, searchOff: false } });
  renderSettings("/settings/people", { auth: { ...auth, state }, api: { users: async () => users, userAccess: async () => ({ made: [], servers: [] }), setUserRole: async (_, next) => { role = next; return []; } } });
  await user.click(await screen.findByRole("button", { name: "Change role sam" }));
  await user.click(screen.getByLabelText("Editor"));
  expect(screen.getByText("That's you. Only another administrator can give these settings back to you.")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Change the role" }));
  await screen.findByRole("heading", { name: "Only administrators can see this" });
});

test("adding a user, with the keyboard", async () => {
  const user = userEvent.setup();
  const createUser = vi.fn(createSampleSettings().createUser);
  renderSettings("/settings/people", { api: { createUser } });
  await user.click(await screen.findByRole("button", { name: "Add a user" }));
  expect(document.activeElement).toBe(screen.getByLabelText("Username"));
  await user.keyboard(" wren {Tab}correct horse battery");
  await user.click(screen.getByLabelText("Administrator"));
  await user.click(screen.getByRole("button", { name: "Add the user" }));
  await screen.findByText(/^wren can sign in now/);
  expect(createUser).toHaveBeenCalledWith({ username: "wren", password: "correct horse battery", role: "admin" });
  expect(screen.queryByLabelText("Username")).toBeNull();
});

test("a password can be made up, and is then shown", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/people");
  await user.click(await screen.findByRole("button", { name: "Add a user" }));
  const password = screen.getByLabelText<HTMLInputElement>("Password");
  expect(password.type).toBe("password");
  await user.click(screen.getByRole("button", { name: "Make one up" }));
  expect(password.type).toBe("text");
  expect(password.value).toMatch(/^[a-z2-9]{5}(-[a-z2-9]{5}){3}$/);
});

test("a username that's taken can be changed without typing the rest again", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/people");
  await user.click(await screen.findByRole("button", { name: "Add a user" }));
  await user.keyboard("Robin{Tab}correct horse battery{Enter}");
  expect((await screen.findByRole("alert")).textContent).toBe("Somebody already has that username.");
  expect(document.activeElement).toBe(screen.getByLabelText("Username"));
  expect(screen.getByLabelText<HTMLInputElement>("Password").value).toBe("correct horse battery");
});

test("disabling somebody takes a second step, and Escape calls it off", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/people");
  const disable = await screen.findByRole("button", { name: "Disable robin" });
  await user.click(disable);
  // Enter pressed twice mustn't do it.
  expect(document.activeElement?.textContent).toBe("Cancel");
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("group", { name: "Disable robin" })).toBeNull();
  expect(document.activeElement).toBe(disable);

  await user.click(disable);
  await user.click(screen.getByRole("button", { name: "Disable the account" }));
  await screen.findByText("robin can't sign in any more.");
  await waitFor(async () => expect((await row("robin")).textContent).toContain("Editor, disabled"));
  // The buttons are gone, so the focus is on what was done instead of nowhere.
  await waitFor(() => expect(document.activeElement?.textContent).toBe("robin can't sign in any more."));
});

test("somebody who was disabled can be let in again", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/people");
  await user.click(await screen.findByRole("button", { name: "Enable lee" }));
  await screen.findByText("lee can sign in again.");
  expect(within(await row("lee")).getByRole("button", { name: "Disable lee" })).toBeTruthy();
});

test("the server's own words say why something was refused", async () => {
  const user = userEvent.setup();
  const why = ["this is the only administrator", "the log can't be written, because the disk is full, so nothing was changed"];
  for (const message of why) {
    renderSettings("/settings/people", { api: { disableUser: () => Promise.reject(new ConnectError(message, Code.FailedPrecondition)) } });
    await user.click(await screen.findByRole("button", { name: "Disable robin" }));
    await user.click(screen.getByRole("button", { name: "Disable the account" }));
    expect((await screen.findByRole("alert")).textContent!.toLowerCase()).toContain(message);
    cleanup();
  }
});

describe("people who come through a provider", () => {
  test("wait until somebody lets them in, and what they call themselves is only text", async () => {
    const user = userEvent.setup();
    const letIn = vi.fn(createSampleSettings().letIn);
    renderSettings("/settings/people", { api: { ...createSampleSettings(), letIn } });
    const waiting = within(await screen.findByRole("region", { name: "Waiting to be let in" }));
    const wren = waiting.getByRole("heading", { name: "wren" }).closest("li")!;
    expect(wren.textContent).toContain("Wren Alder, wren@example.com");
    expect(wren.textContent).toContain("From login.example.com, tried 50 minutes ago");
    expect(wren.textContent).not.toContain("Look twice");
    const other = waiting.getByRole("heading", { name: "ash-2" }).closest("li")!;
    expect(other.textContent).toContain("ash@example.net, an address that nobody has checked");
    expect(other.textContent).toContain("Look twice: they're called ash there, and somebody here has or had that name.");
    expect(other.textContent).toContain("first tried 3 days ago, and last 20 hours ago");
    expect(document.querySelector("main b")).toBeNull();
    expect(document.body.textContent).not.toContain("\u202e");
    // Those who can sign in already are under a heading of their own.
    expect(within(screen.getByRole("region", { name: "Who can sign in" })).getByRole("heading", { name: "sam" })).toBeTruthy();

    await user.click(within(wren).getByRole("button", { name: "Let in wren" }));
    // The least is chosen until somebody says otherwise.
    expect(screen.getByLabelText<HTMLInputElement>("Viewer").checked).toBe(true);
    await user.click(screen.getByLabelText("Editor"));
    await user.click(screen.getByRole("button", { name: "Let them in" }));
    await screen.findByText("wren can sign in now.");
    expect(letIn).toHaveBeenCalledWith("waiting_wren", "member");
  });

  test("can be turned away, and without any there's no list", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/people");
    for (const name of ["wren", "ash-2"]) {
      await user.click(await screen.findByRole("button", { name: `Turn away ${name}` }));
      await screen.findByText(`${name} isn't waiting any more.`);
    }
    await waitFor(() => expect(screen.queryByRole("region", { name: "Waiting to be let in" })).toBeNull());
  });

  test("have no password to reset, but can be given one", async () => {
    const user = userEvent.setup();
    const removeLink = vi.fn(createSampleSettings().removeLink);
    renderSettings("/settings/people", { api: { ...createSampleSettings(), removeLink } });
    const kit = await row("kit@example.com");
    expect(kit.textContent).toContain("Signs in through login.example.com");
    expect(within(kit).queryByRole("button", { name: /^Reset password/ })).toBeNull();
    await user.click(within(kit).getByRole("button", { name: "Give a password kit@example.com" }));
    expect(screen.getByText(/can't sign in through/).textContent).toBe("After this, kit@example.com can't sign in through login.example.com any more.");
    await user.type(screen.getByLabelText("New password"), "correct horse battery");
    await user.click(screen.getByRole("button", { name: "Give them this password" }));
    await screen.findByText(/^kit@example.com signs in with a password now/);
    expect(removeLink).toHaveBeenCalledWith("user_kit", "correct horse battery");
  });
});

describe("a role that comes from a group", () => {
  const byGroup = async () => (await createSampleSettings().users()).map((u) => (u.username === "robin" ? { ...u, roleByGroup: true, link: { issuer: "ldap:5a80c06f", since: new Date() } } : u));

  test("shows, and an administrator can make it theirs without changing it", async () => {
    const user = userEvent.setup();
    const setUserRole = vi.fn(async () => []);
    const users = await byGroup();
    renderSettings("/settings/people", { api: { users: async () => users, setUserRole } });
    expect((await row("robin")).textContent).toContain("Editor, by group");
    await user.click(screen.getByRole("button", { name: "Change role robin" }));
    expect(screen.getByLabelText<HTMLSelectElement>("Role").value).toBe("group");
    await user.selectOptions(screen.getByLabelText("Role"), "Editor");
    expect(screen.getByText(/whichever groups they.re in/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Change the role" }));
    await waitFor(() => expect(setUserRole).toHaveBeenCalledWith("user_robin", "member", [], undefined));
  });

  test("can be had back, and it says before what that means", async () => {
    const user = userEvent.setup();
    const users = (await createSampleSettings().users()).map((u) => (u.username === "ash" ? { ...u, groupsThere: true, link: { issuer: "ldap:5a80c06f", since: new Date() } } : u));
    const answers: { role?: Role; group: string }[] = [{ role: "member", group: "Help desk" }, { group: "" }];
    const leaveRoleToGroups = vi.fn(async () => {});
    const roleByGroup = vi.fn(async () => answers[0]!);
    renderSettings("/settings/people", { api: { users: async () => users, roleByGroup, leaveRoleToGroups } });
    // Whoever has a password here isn't offered that.
    await user.click(await screen.findByRole("button", { name: "Change role robin" }));
    expect(screen.queryByText("By group")).toBeNull();
    expect(screen.getAllByRole("radio")).toHaveLength(3);
    await user.click(screen.getByRole("button", { name: "Cancel" }));

    await user.click(screen.getByRole("button", { name: "Change role ash" }));
    expect(roleByGroup).not.toHaveBeenCalled();
    await user.selectOptions(screen.getByLabelText("Role"), "By group");
    expect((await screen.findByText(/^They.re in/)).textContent).toMatch(/Help desk, which makes them an editor, within half an hour\..*keys and tokens pause then/);
    await user.click(screen.getByRole("button", { name: "Change the role" }));
    await waitFor(() => expect(leaveRoleToGroups).toHaveBeenCalledWith("user_ash", undefined));

    answers.shift();
    await user.click(await screen.findByRole("button", { name: "Change role ash" }));
    await user.selectOptions(screen.getByLabelText("Role"), "By group");
    await screen.findByText(/^They.re in none of the groups that give a role, so they.re out/);
  });

  test("waits for the next sign-in if it's a provider that nobody can ask", async () => {
    const user = userEvent.setup();
    const users = (await createSampleSettings().users()).map((u) => (u.username === "ash" ? { ...u, groupsThere: true, link: { issuer: "https://login.example.com/realms/x", since: new Date() } } : u));
    const leaveRoleToGroups = vi.fn(async () => {});
    renderSettings("/settings/people", { api: { users: async () => users, roleByGroup: async () => ({ group: "", atSignIn: true }), leaveRoleToGroups } });
    await user.click(await screen.findByRole("button", { name: "Change role ash" }));
    await user.selectOptions(screen.getByLabelText("Role"), "By group");
    expect((await screen.findByText(/^They keep this role/)).textContent).toMatch(/until their next sign-in\.$/);
    // That's no answer that they're in none.
    expect(screen.queryByText(/in none of the groups that give a role/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Change the role" }));
    await waitFor(() => expect(leaveRoleToGroups).toHaveBeenCalledWith("user_ash", undefined));
  });

  test("isn't left to groups that the directory doesn't say", async () => {
    const user = userEvent.setup();
    const users = (await createSampleSettings().users()).map((u) => (u.username === "ash" ? { ...u, groupsThere: true } : u));
    renderSettings("/settings/people", { api: { users: async () => users, roleByGroup: () => Promise.reject(new ConnectError("the directory doesn't say", Code.Unavailable)) } });
    await user.click(await screen.findByRole("button", { name: "Change role ash" }));
    await user.selectOptions(screen.getByLabelText("Role"), "By group");
    await screen.findByText(/directory doesn't say/i);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Change the role" }).disabled).toBe(true);
  });

  test("of an administrator again has their keys go on, and it says so before", async () => {
    const user = userEvent.setup();
    const users = (await createSampleSettings().users()).map((u) => (u.username === "robin" ? { ...u, takeAdmin: 1 } : u));
    const made = [
      { id: "k1", kind: "key" as const, name: "Firewall", created: new Date(), paused: true, takesAdmin: true },
      { id: "k2", kind: "key" as const, name: "Only paused", created: new Date(), paused: true },
    ];
    renderSettings("/settings/people", { api: { users: async () => users, userAccess: async () => ({ made, servers: [] }) } });
    await user.click(await screen.findByRole("button", { name: "Change role robin" }));
    await user.click(screen.getByLabelText("Viewer"));
    expect(screen.queryByText(/on working/)).toBeNull();
    await user.click(screen.getByLabelText("Administrator"));
    expect((await screen.findByText(/^1 key goes on working/)).textContent).toMatch(/Revoke it first if nobody should use it/);
    expect(screen.queryByText("Lookup key Only paused")).toBeNull();
  });

  test("has to be chosen once the directory doesn't count any more", async () => {
    const user = userEvent.setup();
    const users = await byGroup();
    const removeLink = vi.fn(createSampleSettings().resetPassword as never);
    renderSettings("/settings/people", { api: { users: async () => users.map((u) => ({ ...u, takeAdmin: 1 })), removeLink, userAccess: async () => ({ made: [{ id: "k1", kind: "key", name: "Firewall", created: new Date(), paused: true, takesAdmin: true }], servers: [] }) } });
    await user.click(await screen.findByRole("button", { name: "Give a password robin" }));
    // As an administrator, what waits for that goes on, and it says so before.
    await user.click(screen.getByLabelText("Administrator"));
    await screen.findByText(/^1 key goes on working/);
    await user.click(screen.getByLabelText("Viewer"));
    await user.type(screen.getByLabelText("New password"), "correct horse battery");
    await user.click(screen.getByRole("button", { name: "Give them this password" }));
    await waitFor(() => expect(removeLink).toHaveBeenCalledWith("user_robin", "correct horse battery", "viewer", undefined));
  });
});

describe("keys that pause", () => {
  const made = [
    { id: "k1", kind: "key" as const, name: "Firewall", created: new Date(), paused: true },
    { id: "k2", kind: "key" as const, name: "Enrichment", created: new Date(), paused: true },
    { id: "k3", kind: "key" as const, name: "Not paused", created: new Date() },
    { id: "t1", kind: "eye_token" as const, name: "Warehouse", created: new Date(), paused: true },
  ];
  const withPaused = async (name: string, more: object) => (await createSampleSettings().users()).map((u) => (u.username === name ? { ...u, paused: 3, ...more } : u));

  test("go on with a password instead of the directory, and it says so before", async () => {
    const user = userEvent.setup();
    const users = await withPaused("robin", { link: { issuer: "ldap:5a80c06f", since: new Date() } });
    renderSettings("/settings/people", { api: { users: async () => users, userAccess: async () => ({ made, servers: [] }) } });
    await user.click(await screen.findByRole("button", { name: "Give a password robin" }));
    expect((await screen.findByText(/^2 keys and 1 enrollment token go on working\./)).textContent).toContain("Revoke them first if nobody should use them.");
    expect(screen.getByText("Lookup key Firewall")).toBeTruthy();
    expect(screen.queryByText("Lookup key Not paused")).toBeNull();
  });

  test("go on with somebody who's enabled, after a second step", async () => {
    const user = userEvent.setup();
    const users = await withPaused("lee", {});
    const enableUser = vi.fn(createSampleSettings().enableUser);
    renderSettings("/settings/people", { api: { users: async () => users, userAccess: async () => ({ made, servers: [] }), enableUser } });
    await user.click(await screen.findByRole("button", { name: "Enable lee" }));
    await screen.findByText(/^2 keys and 1 enrollment token go on working\./);
    expect(enableUser).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Enable the account" }));
    await waitFor(() => expect(enableUser).toHaveBeenCalledWith("user_lee"));
  });

  test("don't go on by an administrator while the directory answers for somebody", async () => {
    const user = userEvent.setup();
    const users = await withPaused("lee", { shutOut: true, link: { issuer: "ldap:5a80c06f", since: new Date() } });
    const enableUser = vi.fn(createSampleSettings().enableUser);
    renderSettings("/settings/people", { api: { users: async () => users, userAccess: async () => ({ made, servers: [] }), enableUser } });
    await user.click(await screen.findByRole("button", { name: "Enable lee" }));
    await waitFor(() => expect(enableUser).toHaveBeenCalledWith("user_lee"));
    expect(screen.queryByText(/go on working/)).toBeNull();
  });

  test("aren't among what still works once somebody is disabled", async () => {
    const user = userEvent.setup();
    const users = await withPaused("ash", {});
    renderSettings("/settings/people", { api: { users: async () => users, userAccess: async () => ({ made, servers: [] }), disableUser: async () => made } });
    await user.click(await screen.findByRole("button", { name: "Disable ash" }));
    await user.click(await screen.findByRole("button", { name: "Disable the account" }));
    await screen.findByText("ash can't sign in any more. What they made still works: lookup key Not paused.");
  });
});

test("whom the directory has shut out looks different, and an administrator can keep them out", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const users = (await sample.users()).map((u) => (u.username === "ash" ? { ...u, disabled: true, shutOut: true, link: { issuer: "ldap:5a80c06f", since: new Date() } } : u));
  const disableUser = vi.fn(async () => []);
  renderSettings("/settings/people", { auth: fakeAuth({ signedIn: {}, directories: [{ id: "dir_1", name: "Campus", issuer: "ldap:5a80c06f" }] }), api: { users: async () => users, disableUser } });
  expect((await row("ash")).textContent).toMatch(/Campus has shut them out, so their keys pause.*Signs in through Campus/);
  await user.click(screen.getByRole("button", { name: "Disable here too ash" }));
  await user.click(await screen.findByRole("button", { name: "Disable the account" }));
  await waitFor(() => expect(disableUser).toHaveBeenCalledWith("user_ash", []));
});

test("somebody who's disabled can have a password instead of their link, and stays disabled", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const users = (await sample.users()).map((u) => (u.username === "ash" ? { ...u, disabled: true, paused: 1, link: { issuer: "https://login.example.com", since: new Date() } } : u.username === "lee" ? { ...u, disabled: true, link: undefined } : u));
  const removeLink = vi.fn(async () => users[0]!);
  renderSettings("/settings/people", { api: { ...sample, users: async () => users, removeLink } });
  await user.click(await screen.findByRole("button", { name: "Give a password ash" }));
  // Without a link, there's nothing that this would change.
  expect(screen.queryByRole("button", { name: "Give a password lee" })).toBeNull();
  // Nothing goes on by this.
  expect(screen.queryByText(/on working/)).toBeNull();
  await user.type(screen.getByLabelText("New password"), "correct horse battery");
  await user.click(screen.getByRole("button", { name: "Give them this password" }));
  await screen.findByText("ash has a password now, and stays disabled.");
  expect(removeLink).toHaveBeenCalledWith("user_ash", "correct horse battery");
});

test("a role that nobody has touched isn't given again after somebody else has given another one", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let theirs = false;
  const users = async () => (await sample.users()).map((u) => (u.username === "robin" ? { ...u, revision: theirs ? "r2" : "r1", role: theirs ? ("admin" as const) : ("viewer" as const) } : u));
  const setUserRole = vi.fn(async () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)));
  const page = renderSettings("/settings/people", { api: { users, setUserRole } });
  await user.click(await screen.findByRole("button", { name: "Change role robin" }));
  theirs = true;
  await page.refresh();
  await user.click(screen.getByRole("button", { name: "Change the role" }));
  expect(setUserRole).not.toHaveBeenCalled();
  // Whoever has chosen one is told first, also what it takes away.
  await user.click(screen.getByRole("button", { name: "Change role robin" }));
  await user.click(screen.getByLabelText("Editor"));
  expect(await screen.findByText("They haven't made a key or a token that still works.")).toBeTruthy();
});

test("somebody who's disabled can be removed, and it says before what goes with them", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  await sample.disableUser("user_ash", []);
  const removeUser = vi.fn(sample.removeUser);
  renderSettings("/settings/people", { api: { ...sample, removeUser } });
  expect(within(await row("robin")).queryByRole("button", { name: /^Remove/ })).toBeNull();
  await user.click(await screen.findByRole("button", { name: "Remove ash" }));
  const goes = (await screen.findByText("These keys and tokens stop working for good:")).nextElementSibling!;
  expect(goes.textContent).toContain("Lookup key Log enrichment");
  expect(goes.children.length).toBe(3);
  const goOn = screen.getByText("Servers that they added go on reporting:");
  expect([...goOn.nextElementSibling!.children].map((li) => li.textContent)).toEqual(["DHCP East", "East"]);
  expect(goes.compareDocumentPosition(goOn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.queryByText(/They can come back/)).toBeNull();
  expect(removeUser).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Remove the user" }));
  await screen.findByText("ash is removed. Revoked with them: 3 keys and tokens.");
  expect(removeUser).toHaveBeenCalledWith("user_ash");
  expect(screen.queryByRole("heading", { name: "ash" })).toBeNull();
});

test("nobody can be removed before it says what stops working", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  await sample.disableUser("user_ash", []);
  let answer = (_: { made: UserAccess[]; servers: string[] }) => {};
  const userAccess = vi.fn(() => new Promise<Parameters<typeof answer>[0]>((resolve) => (answer = resolve)));
  renderSettings("/settings/people", { api: { ...sample, userAccess } });
  await user.click(await screen.findByRole("button", { name: "Remove ash" }));
  const remove = await screen.findByRole<HTMLButtonElement>("button", { name: "Remove the user" });
  expect(remove.disabled).toBe(true);
  await waitFor(() => expect(userAccess).toHaveBeenCalled());
  answer({ made: [], servers: [] });
  await waitFor(() => expect(remove.disabled).toBe(false));
  await user.click(remove);
  await screen.findByText("ash is removed.");
});

test("removing somebody who's linked says that they can come back", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  await sample.disableUser("user_kit", []);
  renderSettings("/settings/people", { api: sample });
  await user.click(await screen.findByRole("button", { name: "Remove kit@example.com" }));
  expect((await screen.findByText(/They can come back/)).textContent).toMatch(/^They can come back as long as .+ lets them sign in\.$/);
});
