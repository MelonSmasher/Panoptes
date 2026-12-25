import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { renderSettings } from "../testing";

const refusal = new ConnectError("the current password is wrong", Code.PermissionDenied);

async function fill(current: string, next: string) {
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Current password"), current);
  await user.type(screen.getByLabelText("New password"), next);
  await user.click(screen.getByRole("button", { name: "Change the password" }));
}

test("says who is signed in, and what they are", async () => {
  renderSettings("/settings/account", { auth: fakeAuth({ signedIn: { username: "robin", role: "member" } }) });
  expect(await screen.findByText(/You're signed in as/)).toHaveProperty("textContent", "You're signed in as robin, an editor of Fernwood.");
});

test("a changed password leaves nothing in the form", async () => {
  const auth = fakeAuth({ signedIn: {} });
  const change = vi.spyOn(auth, "changePassword");
  renderSettings("/settings/account", { auth });
  await fill("old password", "correct horse battery");
  await screen.findByText(/^Your password is changed\./);
  expect(change).toHaveBeenCalledWith("old password", "correct horse battery");
  expect(screen.getByLabelText<HTMLInputElement>("Current password").value).toBe("");
  expect(screen.getByLabelText<HTMLInputElement>("New password").value).toBe("");
});

test("a wrong current password can be corrected without choosing the new one again", async () => {
  renderSettings("/settings/account", { auth: fakeAuth({ signedIn: {}, refusal }) });
  await fill("wrong", "correct horse battery");
  expect((await screen.findByRole("alert")).textContent).toBe("That isn't your current password.");
  const current = screen.getByLabelText<HTMLInputElement>("Current password");
  expect(current.value).toBe("");
  expect(document.activeElement).toBe(current);
  expect(screen.getByLabelText<HTMLInputElement>("New password").value).toBe("correct horse battery");
});

test("signs out here too, because phones have no room for it in the header", async () => {
  const auth = fakeAuth({ signedIn: {} });
  const signOut = vi.spyOn(auth, "signOut");
  renderSettings("/settings/account", { auth });
  const user = userEvent.setup();
  const buttons = await screen.findAllByRole("button", { name: "Sign out" });
  await user.click(buttons.at(-1)!);
  await screen.findByLabelText("Username");
  expect(signOut).toHaveBeenCalledOnce();
});

test("signs out everywhere, without asking for anything", async () => {
  const auth = fakeAuth({ signedIn: {} });
  const signOutEverywhere = vi.spyOn(auth, "signOutEverywhere");
  renderSettings("/settings/account", { auth });
  await userEvent.setup().click(await screen.findByRole("button", { name: "Sign out everywhere" }));
  await screen.findByLabelText("Username");
  expect(signOutEverywhere).toHaveBeenCalledOnce();
});

describe("signing in through a provider", () => {
  const identity = { issuer: "https://login.example.com", username: "r.fern", name: "Robin Fern", email: "robin@example.com", emailConfirmed: true };
  const robin = { username: "robin", role: "member" } as const;

  test("begins with the password, and leads there", async () => {
    const user = userEvent.setup();
    const auth = fakeAuth({ signedIn: robin, provider: "Example ID", refusal: new ConnectError("the current password is wrong", Code.PermissionDenied) });
    const leave = vi.fn();
    renderSettings("/settings/account", { auth, leave });
    await user.click(await screen.findByRole("button", { name: "Sign in with Example ID instead" }));
    expect(document.activeElement).toBe(screen.getByLabelText("Your password"));
    await user.type(screen.getByLabelText("Your password"), "wrong{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe("That isn't your current password.");
    expect(leave).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText("Your password"), "right{Enter}");
    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://login.example.com/?link"));
  });

  test("asks who came back, and says that the password goes", async () => {
    const user = userEvent.setup();
    const app = renderSettings("/settings/account?result=link", { auth: fakeAuth({ signedIn: robin, provider: "Example ID", pending: identity }) });
    const panel = (await screen.findByRole("heading", { name: "Is this you?" })).parentElement!;
    expect(panel.textContent).toContain("Atlogin.example.comUsernamer.fernNameRobin FernE-mailrobin@example.com");
    expect(panel.textContent).toContain("Whoever is that there is robin here from now on. Your password is gone after this");
    expect(screen.queryByRole("heading", { name: "Change your password" })).toBeNull();
    // Enter pressed twice mustn't do it.
    expect(document.activeElement?.textContent).toBe("No, that's somebody else");
    await user.click(screen.getByRole("button", { name: "Yes, link my account" }));
    await screen.findByText("From now on, you sign in through login.example.com. Your password is gone.");
    expect(app.location()).toBe("/settings/account");
    expect(screen.getByText(/^You sign in through/).textContent).toMatch(/^You sign in through Example ID since .*, and have no password here/);
    expect(screen.queryByRole("heading", { name: "Change your password" })).toBeNull();
  });

  test("somebody else there is turned down", async () => {
    const user = userEvent.setup();
    const auth = fakeAuth({ signedIn: robin, provider: "Example ID", pending: { ...identity, name: "", emailConfirmed: false } });
    const [cancel, confirm] = [vi.spyOn(auth, "cancelLink"), vi.spyOn(auth, "confirmLink")];
    const app = renderSettings("/settings/account?result=link", { auth });
    const panel = (await screen.findByRole("heading", { name: "Is this you?" })).parentElement!;
    expect(panel.textContent).toContain("robin@example.com, which nobody there has checked");
    expect(panel.textContent).not.toContain("Name:");
    await user.click(screen.getByRole("button", { name: "No, that's somebody else" }));
    await waitFor(() => expect(app.location()).toBe("/settings/account"));
    expect(cancel).toHaveBeenCalledOnce();
    expect(confirm).not.toHaveBeenCalled();
    expect(await screen.findByRole("heading", { name: "Change your password" })).toBeTruthy();
  });

  test("says what went wrong, or that it's too late", async () => {
    const auth = () => fakeAuth({ signedIn: robin, provider: "Example ID" });
    renderSettings("/settings/account?result=taken", { auth: auth() });
    expect((await screen.findByText(/signs in as that person already/)).textContent).toBe("Somebody here signs in as that person already.");
    cleanup();
    renderSettings("/settings/account?result=link", { auth: auth() });
    expect((await screen.findByText(/nothing to confirm any more/)).textContent).toContain("within ten minutes");
    expect(screen.getByRole("link", { name: "Start again" }).getAttribute("href")).toBe("/settings/account");
  });

  test("isn't for the owner, and isn't mentioned without a provider", async () => {
    renderSettings("/settings/account", { auth: fakeAuth({ signedIn: { owner: true }, provider: "Example ID" }) });
    expect((await screen.findByText(/^As the owner/)).textContent).toBe("As the owner, you keep your password: it works even if Example ID doesn't.");
    expect(screen.queryByRole("button", { name: /instead$/ })).toBeNull();
    cleanup();
    renderSettings("/settings/account", { auth: fakeAuth({ signedIn: robin }) });
    await screen.findByRole("heading", { name: "Change your password" });
    expect(screen.queryByRole("button", { name: /instead$/ })).toBeNull();
  });
});

test("whoever has an account in a directory can switch to it", async () => {
  const user = userEvent.setup();
  const campus = { id: "dir_1", name: "Campus", issuer: "ldap:5a80c06f" };
  renderSettings("/settings/account", { auth: fakeAuth({ signedIn: { username: "robin", role: "member" }, directories: [campus], refusal: new ConnectError("the current password is wrong", Code.PermissionDenied) }) });
  await user.click(await screen.findByRole("button", { name: "Sign in with Campus instead" }));
  await user.type(screen.getByLabelText("Your password here"), "wrong");
  await user.type(screen.getByLabelText("Your username in Campus"), "r.fern");
  await user.type(screen.getByLabelText("Your password in Campus"), "correct horse{Enter}");
  expect((await screen.findByRole("alert")).textContent).toBe("That isn't your current password.");
  await user.type(screen.getByLabelText("Your password here"), "right{Enter}");
  await screen.findByRole("heading", { name: "Is this you?" });
  expect(screen.getByText("r.fern")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Yes, link my account" }));
  await screen.findByText("From now on, you sign in through Campus. Your password is gone.");
  expect(screen.getByText(/^You sign in through/).textContent).toContain("Campus");
});
