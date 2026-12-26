import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect";
import { act, cleanup, screen, waitFor } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { Role, SessionService } from "../gen/panoptes/api/v1/session_pb";
import { fakeAuth, page, renderApp } from "../test/render";
import { serverAuth } from "./auth";
import { goingTo, wasGoingTo } from "./returning";
import { useSession } from "./SessionGate";

const pages = [page("/device/:id", () => <h1>A device</h1>)];
const refused = (code: Code) => new ConnectError("refused", code);

test("signing in leads to the page that was asked for", async () => {
  const user = userEvent.setup();
  const app = renderApp(pages, { at: "/device/dev_1", auth: fakeAuth() });

  const username = await screen.findByLabelText("Username");
  expect(document.activeElement).toBe(username);
  expect(screen.queryByText("A device")).toBeNull();
  await user.keyboard("sam{Tab}correct{Enter}");

  await screen.findByRole("heading", { name: "A device" });
  expect(app.location()).toBe("/device/dev_1");
});

test("what one person has on a page isn't there for the next one", async () => {
  const user = userEvent.setup();
  const auth = fakeAuth({ signedIn: {} });
  const { state } = auth;
  let who = "sam";
  auth.state = async () => {
    const now = await state();
    return { ...now, session: { ...now.session!, username: who } };
  };
  function Page() {
    const { session, refresh } = useSession();
    const [kept, setKept] = useState("nothing");
    return (
      <>
        <h1>{`${session.username} has ${kept}`}</h1>
        <button onClick={() => setKept("a key")}>Make a key</button>
        <button onClick={() => void refresh()}>Ask again</button>
      </>
    );
  }
  renderApp([page("/", Page)], { auth });
  await user.click(await screen.findByRole("button", { name: "Make a key" }));
  await user.click(screen.getByRole("button", { name: "Ask again" }));
  await screen.findByRole("heading", { name: "sam has a key" }); // it's still the same person
  who = "robin"; // who has signed in on another tab
  await user.click(screen.getByRole("button", { name: "Ask again" }));
  await screen.findByRole("heading", { name: "robin has nothing" });
});

test("a wrong password says so, and is ready for the next one", async () => {
  const user = userEvent.setup();
  renderApp(pages, { auth: fakeAuth({ refusal: refused(Code.Unauthenticated) }) });

  await user.type(await screen.findByLabelText("Username"), "sam");
  await user.type(screen.getByLabelText("Password"), "wrong{Enter}");

  expect((await screen.findByRole("alert")).textContent).toBe("That username and password don't match.");
  const password = screen.getByLabelText<HTMLInputElement>("Password");
  expect(password.value).toBe("");
  expect(document.activeElement).toBe(password);
  expect(screen.getByLabelText<HTMLInputElement>("Username").value).toBe("sam");
});

test("an unreachable server isn't mistaken for a wrong password", async () => {
  const user = userEvent.setup();
  renderApp(pages, { auth: fakeAuth({ refusal: new TypeError("Failed to fetch") }) });

  await user.type(await screen.findByLabelText("Username"), "sam");
  await user.type(screen.getByLabelText("Password"), "wrong{Enter}");

  expect((await screen.findByRole("alert")).textContent).toContain("Can't reach the Panoptes server");
  expect(screen.getByLabelText<HTMLInputElement>("Password").value).toBe("wrong");
});

test("a session that ends asks for the password again, and says why", async () => {
  const app = renderApp(pages, { at: "/device/dev_1" });
  await screen.findByRole("heading", { name: "A device" });

  act(() => app.endSession());

  expect((await screen.findByRole("status")).textContent).toContain("Your session ended");
  expect(screen.queryByText("A device")).toBeNull();
});

test("signing out doesn't claim that the session ended by itself", async () => {
  const user = userEvent.setup();
  renderApp(pages, { at: "/device/dev_1" });
  await user.click(await screen.findByRole("button", { name: "sam" }));
  await user.click(screen.getByRole("button", { name: "Sign out" }));

  await screen.findByLabelText("Username");
  expect(screen.queryByRole("status")).toBeNull();
});

describe("a new installation", () => {
  async function fill(user: UserEvent, code: string) {
    await user.type(await screen.findByLabelText(/^Setup code/), code);
    await user.type(screen.getByLabelText("Organization"), "Fernwood");
    await user.type(screen.getByLabelText("Username"), "sam");
    await user.type(screen.getByLabelText(/^Password/), "correct horse battery");
    await user.click(screen.getByRole("button", { name: "Create the administrator" }));
  }

  test("starts with its first user, who is then signed in", async () => {
    const auth = fakeAuth({ setupNeeded: true });
    const setUp = vi.spyOn(auth, "setUp");
    renderApp(pages, { at: "/device/dev_1", auth });
    await fill(userEvent.setup(), " right ");
    await screen.findByRole("heading", { name: "A device" });
    expect(setUp).toHaveBeenCalledWith({
      code: "right",
      organization: "Fernwood",
      username: "sam",
      password: "correct horse battery",
    });
  });

  test("a wrong code can be corrected without typing the rest again", async () => {
    renderApp(pages, { auth: fakeAuth({ setupNeeded: true, refusal: refused(Code.PermissionDenied) }) });
    await fill(userEvent.setup(), "guess");
    expect((await screen.findByRole("alert")).textContent).toContain("That isn't the setup code.");
    expect(screen.getByLabelText<HTMLInputElement>(/^Setup code/).value).toBe("");
    expect(screen.getByLabelText<HTMLInputElement>("Username").value).toBe("sam");
  });
});

describe("the server's session service", () => {
  test("says who is signed in, or that nobody is", async () => {
    let session: { username: string; role: Role; organization: string; owner?: boolean; searchOff?: boolean } | undefined;
    const auth = serverAuth(
      createRouterTransport(({ service }) => {
        service(SessionService, {
          getSession: () => ({ session, setupNeeded: false }),
          signIn: ({ username }) => ({ session: (session = { username, role: Role.ADMIN, organization: "Fernwood" }) }),
          signOut() {
            session = undefined;
            return {};
          },
        });
      }),
    );
    expect(await auth.state()).toEqual({ session: null, setupNeeded: false });
    const sam = { username: "sam", role: "admin", organization: "Fernwood", owner: false, searchOff: false };
    expect(await auth.signIn("sam", "x")).toEqual(sam);
    expect(await auth.state()).toEqual({ session: sam, setupNeeded: false });
    session = { ...session!, role: Role.VIEWER, owner: true };
    expect((await auth.state()).session).toMatchObject({ role: "viewer", owner: true });
    session = { ...session!, searchOff: true };
    expect((await auth.state()).session!.searchOff).toBe(true);
    // One from a newer server may do the least, as far as the pages know.
    session = { ...session!, role: 9 as Role };
    expect((await auth.state()).session!.role).toBe("viewer");
    await auth.signOut();
    expect(await auth.state()).toEqual({ session: null, setupNeeded: false });
  });

  test("knows the provider, who signs in through it, and who came back from there", async () => {
    const linkedAt = timestampFromDate(new Date("2026-12-01T00:00:00Z"));
    const identity = { issuer: "https://login.example.com", subject: "s-1", username: "r.fern", name: "Robin Fern", email: "robin@example.com", emailConfirmed: false };
    const done: string[] = [];
    let there: typeof identity | undefined = identity;
    const auth = serverAuth(
      createRouterTransport(({ service }) =>
        service(SessionService, {
          getSession: () => ({ session: { username: "robin", role: Role.MEMBER, organization: "Fernwood", link: { issuer: identity.issuer, linkedAt } }, singleSignOn: { name: "Example ID" } }),
          startSignIn: ({ returnTo }) => ({ url: `https://login.example.com/in?${returnTo}` }),
          startLink: ({ currentPassword }) => ({ url: `https://login.example.com/link?${currentPassword}` }),
          getPendingLink: () => ({ identity: there }),
          confirmLink: () => (done.push("confirm"), {}),
          cancelLink: () => (done.push("cancel"), {}),
        }),
      ),
    );
    expect(await auth.state()).toMatchObject({ provider: "Example ID", session: { link: { issuer: identity.issuer, since: new Date("2026-12-01T00:00:00Z") } } });
    expect(await auth.startSignIn("/map")).toBe("https://login.example.com/in?/map");
    expect(await auth.startLink("pw")).toBe("https://login.example.com/link?pw");
    expect(await auth.pendingLink()).toEqual({ issuer: identity.issuer, username: "r.fern", name: "Robin Fern", email: "robin@example.com", emailConfirmed: false });
    there = undefined;
    expect(await auth.pendingLink()).toBeUndefined();
    await auth.confirmLink();
    await auth.cancelLink();
    expect(done).toEqual(["confirm", "cancel"]);
  });

  test("changes the password", async () => {
    const seen: unknown[] = [];
    const auth = serverAuth(
      createRouterTransport(({ service }) => {
        service(SessionService, {
          changePassword({ currentPassword, newPassword }) {
            seen.push([currentPassword, newPassword]);
            return {};
          },
        });
      }),
    );
    await auth.changePassword("old", "new");
    expect(seen).toEqual([["old", "new"]]);
  });

  test("passes on refusals with their code", async () => {
    const auth = serverAuth(
      createRouterTransport(({ service }) => {
        service(SessionService, {
          signIn() {
            throw refused(Code.Unauthenticated);
          },
        });
      }),
    );
    await expect(auth.signIn("sam", "x")).rejects.toMatchObject({ code: Code.Unauthenticated });
  });
});

describe("single sign-on", () => {
  // Whoever isn't signed in is at no page, so this goes by the browser's own address.
  const visit = (path: string) => window.history.replaceState(null, "", path);
  afterEach(() => {
    visit("/");
    sessionStorage.clear();
  });

  test("is only offered if there's a provider", async () => {
    renderApp(pages, { auth: fakeAuth() });
    await screen.findByRole("button", { name: "Sign in" });
    expect(screen.queryByRole("region", { name: "Single sign-on" })).toBeNull();
    expect(document.activeElement).toBe(screen.getByLabelText("Username"));
  });

  test("comes before the password, and remembers where somebody was going", async () => {
    const user = userEvent.setup();
    visit("/device/dev_1?tab=ports");
    const leave = vi.fn();
    renderApp(pages, { at: "/device/dev_1", auth: fakeAuth({ provider: "Example ID" }), leave });
    const through = await screen.findByRole("button", { name: "Sign in with Example ID" });
    expect(document.activeElement).toBe(through);
    await user.click(through);
    await waitFor(() => expect(leave).toHaveBeenCalledExactlyOnceWith("https://login.example.com/?back=%2Fdevice%2Fdev_1%3Ftab%3Dports"));
    expect(screen.getByRole("button", { name: "Sign in with the password" })).toBeTruthy();
  });

  test("the password still works, if the provider doesn't", async () => {
    const user = userEvent.setup();
    const auth = fakeAuth({ provider: "Example ID" });
    vi.spyOn(auth, "startSignIn").mockRejectedValue(new ConnectError("login.example.com doesn't answer", Code.Unavailable));
    renderApp(pages, { at: "/device/dev_1", auth });
    await user.click(await screen.findByRole("button", { name: "Sign in with Example ID" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Login.example.com doesn't answer.");
    await user.type(screen.getByLabelText("Username"), "sam{Tab}right{Enter}");
    await screen.findByRole("heading", { name: "A device" });
  });

  test("whoever comes back without getting in reads why, and tries again from where they were", async () => {
    const user = userEvent.setup();
    sessionStorage.setItem("panoptes.return-to", "/device/dev_1");
    visit("/sign-in?result=waiting");
    const auth = fakeAuth({ provider: "Example ID" });
    const start = vi.spyOn(auth, "startSignIn");
    const app = renderApp(pages, { at: "/sign-in?result=waiting", auth });
    expect((await screen.findByRole("status")).textContent).toBe("Example ID knows who you are, but nobody here does yet. An administrator has to let you in. After that, sign in the same way.");
    await user.click(screen.getByRole("button", { name: "Sign in with Example ID" }));
    await waitFor(() => expect(start).toHaveBeenCalledWith("/device/dev_1"));
    // Or with a password after all.
    await user.type(screen.getByLabelText("Username"), "sam{Tab}right{Enter}");
    await screen.findByRole("heading", { name: "A device" });
    expect(app.location()).toBe("/device/dev_1");
  });

  test("a word that nobody knows, or that isn't one, is only a failure", async () => {
    for (const result of ["<b>pwned</b>", "constructor", "newer"]) {
      visit(`/sign-in?result=${encodeURIComponent(result)}`);
      renderApp(pages, { at: "/sign-in", auth: fakeAuth({ provider: "Example ID" }) });
      expect((await screen.findByRole("status")).textContent).toBe("That didn't work. Try again.");
      cleanup();
    }
  });

  test("the way back never leads to another site", () => {
    expect(goingTo("/device/dev_1?tab=ports")).toBe("/device/dev_1?tab=ports");
    expect(goingTo("/sign-in?result=failed")).toBe("/device/dev_1?tab=ports");
    expect(goingTo("/settings/account?result=signed_out")).toBe("/settings/account");
    for (const elsewhere of ["//evil.example", "/\\evil.example", "https://evil.example", ""]) {
      sessionStorage.setItem("panoptes.return-to", elsewhere);
      expect(wasGoingTo()).toBe("/");
    }
  });
});

describe("a directory", () => {
  const campus = { id: "dir_1", name: "Campus", issuer: "ldap:5a80c06f" };
  afterEach(() => localStorage.clear());

  test("on a new browser, nothing is chosen, and there's nowhere to type a password", async () => {
    const user = userEvent.setup();
    const auth = { ...fakeAuth({ directories: [campus], refusal: refused(Code.Unauthenticated) }) };
    renderApp(pages, { auth });
    expect((await screen.findAllByRole<HTMLInputElement>("radio")).map((r) => r.checked)).toEqual([false, false]);
    expect(screen.queryByLabelText("Username")).toBeNull();
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(screen.queryByRole("button", { name: /^Sign in/ })).toBeNull();
    // A choice only stays once it has worked.
    await user.click(screen.getByLabelText("Campus"));
    await user.type(screen.getByLabelText("Username"), "sam");
    await user.type(screen.getByLabelText("Password"), "wrong{Enter}");
    await screen.findByRole("alert");
    expect(localStorage.getItem("panoptes.sign-in-with")).toBeNull();
  });

  test("that's gone isn't chosen any more, and without one there's nothing to choose", async () => {
    localStorage.setItem("panoptes.sign-in-with", "dir_gone");
    renderApp(pages, { auth: fakeAuth({ directories: [campus] }) });
    expect((await screen.findAllByRole<HTMLInputElement>("radio")).map((r) => r.checked)).toEqual([false, false]);
    cleanup();
    renderApp(pages, { auth: fakeAuth() });
    expect(await screen.findByLabelText("Password")).toBeTruthy();
    expect(screen.queryByRole("radio")).toBeNull();
  });

  test("is chosen, says where the password goes, and is remembered", async () => {
    const user = userEvent.setup();
    const auth = { ...fakeAuth({ directories: [campus] }), signIn: vi.fn() };
    const signInWithDirectory = vi.fn(auth.signInWithDirectory);
    renderApp(pages, { at: "/device/dev_1", auth: { ...auth, signInWithDirectory } });
    await user.click(await screen.findByLabelText("Campus"));
    await user.type(screen.getByLabelText("Username"), "r.fern");
    await user.type(screen.getByLabelText("Password"), "correct horse");
    await user.click(screen.getByRole("button", { name: "Sign in with Campus" }));
    await screen.findByRole("heading", { name: "A device" });
    expect(signInWithDirectory).toHaveBeenCalledWith("dir_1", "r.fern", "correct horse");
    expect(auth.signIn).not.toHaveBeenCalled();
    expect(localStorage.getItem("panoptes.sign-in-with")).toBe("dir_1");
    cleanup();
    renderApp(pages, { auth: fakeAuth({ directories: [campus] }) });
    expect((await screen.findByLabelText<HTMLInputElement>("Campus")).checked).toBe(true);
    expect(document.activeElement).toBe(screen.getByLabelText("Username"));
  });

  test("isn't told a password of ours, and that choice stays too", async () => {
    const user = userEvent.setup();
    const signInWithDirectory = vi.fn();
    renderApp(pages, { at: "/device/dev_1", auth: { ...fakeAuth({ directories: [campus] }), signInWithDirectory } });
    await user.click(await screen.findByLabelText("Panoptes account"));
    await user.type(screen.getByLabelText("Username"), "sam");
    await user.type(screen.getByLabelText("Password"), "correct{Enter}");
    await screen.findByRole("heading", { name: "A device" });
    expect(signInWithDirectory).not.toHaveBeenCalled();
    cleanup();
    renderApp(pages, { auth: fakeAuth({ directories: [campus] }) });
    expect((await screen.findByLabelText<HTMLInputElement>("Panoptes account")).checked).toBe(true);
  });

  test("whoever isn't known here yet waits, and a refusal doesn't say more than the server", async () => {
    const user = userEvent.setup();
    renderApp(pages, { auth: fakeAuth({ directories: [campus], refusal: refused(Code.Unauthenticated) }) });
    await user.click(await screen.findByLabelText("Campus"));
    await user.type(screen.getByLabelText("Username"), "stranger");
    await user.type(screen.getByLabelText("Password"), "correct{Enter}");
    expect((await screen.findByRole("alert")).textContent).toMatch(/^Campus knows who you are, but nobody here does yet/);
    await user.clear(screen.getByLabelText("Password"));
    await user.type(screen.getByLabelText("Password"), "wrong{Enter}");
    await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/^Campus doesn't let you in: .* or the account can't sign in right now\.$/));
  });
});
