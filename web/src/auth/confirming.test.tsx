import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, createClient, createRouterTransport } from "@connectrpc/connect";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, test, vi } from "vitest";
import { ConfirmationNeeded_With, ConfirmationNeededSchema } from "../gen/panoptes/api/v1/session_pb";
import { LookupKeyService, UserService } from "../gen/panoptes/api/v1/admin_pb";
import { TextField } from "../parts/fields";
import { Form } from "../parts/Form";
import { useServices, type Services } from "../services";
import { fakeAuth, page, renderApp } from "../test/render";
import { arrival, linkFor, takeMark, tellOf, throughGate, tripAt, type Mark } from "./trips";

const needed = (how = ConfirmationNeeded_With.PASSWORD, why = "making a lookup key takes your password again") =>
  new ConnectError(why, Code.FailedPrecondition, undefined, [{ desc: ConfirmationNeededSchema, value: create(ConfirmationNeededSchema, { with: how }) }]);

/** A form that makes a lookup key, as the settings have one. */
function MakesAKey() {
  const { transport } = useServices();
  const [made, setMade] = useState("");
  return (
    <>
      <h1>Keys</h1>
      <Form
        action="Make the key"
        busyAction="Making it…"
        submit={async (field) => {
          const { key } = await createClient(LookupKeyService, transport).createLookupKey({ name: field("name") });
          setMade(key!.name);
        }}
      >
        <TextField label="Name" name="name" required />
      </Form>
      {made && <p role="status">Made {made}</p>}
    </>
  );
}

/** A server that wants to know who it is until somebody has confirmed it. */
function start({ refuse = needed(), again = false, provider = undefined as string | undefined, refusal = new ConnectError("the current password is wrong", Code.PermissionDenied) } = {}) {
  const auth = fakeAuth({ signedIn: {}, refusal, provider });
  let confirmed = false;
  const confirm = vi.spyOn(auth, "confirm").mockImplementation(async (password) => {
    if (password === "wrong") throw refusal;
    confirmed = true;
  });
  const asked: string[] = [];
  const transport = createRouterTransport(({ service }) =>
    service(LookupKeyService, {
      createLookupKey({ name }) {
        asked.push(name);
        if (!confirmed || again) throw refuse;
        return { key: { name } };
      },
    }),
  );
  const beside = vi.fn<Services["beside"]>();
  const app = renderApp([page("/", MakesAKey)], { auth, transport, beside });
  return { app, auth, confirm, asked, beside, confirmed: () => void (confirmed = true) };
}

async function makeKey(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText("Name"), "Perimeter firewall");
  await user.click(screen.getByRole("button", { name: "Make the key" }));
  return within(await screen.findByRole("dialog", { name: "Is it still you?" }));
}

test("it says why it asks, and then goes on by itself with what was typed", async () => {
  const user = userEvent.setup();
  const { asked, confirm } = start();
  const dialog = await makeKey(user);
  expect(dialog.getByText("A lookup key goes on working after you've signed out, for anybody who has it, so this takes your password once more.")).toBeTruthy();
  expect(dialog.getByRole("button", { name: "Create the key" })).toBeTruthy(); // and not "Go on"
  await user.keyboard("correct horse battery{Enter}"); // the field has the focus already
  await screen.findByText("Made Perimeter firewall");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(confirm).toHaveBeenCalledExactlyOnceWith("correct horse battery");
  expect(asked).toEqual(["Perimeter firewall", "Perimeter firewall"]);
});

test("a wrong password can be typed again", async () => {
  const user = userEvent.setup();
  const { asked } = start();
  const dialog = await makeKey(user);
  await user.type(dialog.getByLabelText("Your password"), "wrong{Enter}");
  expect((await dialog.findByRole("alert")).textContent).toBe("That isn't your password.");
  expect(dialog.getByLabelText<HTMLInputElement>("Your password").value).toBe("");
  expect(asked).toHaveLength(1);
  await user.type(dialog.getByLabelText("Your password"), "right{Enter}");
  await screen.findByText("Made Perimeter firewall");
});

test("too many tries say how long to wait", async () => {
  const user = userEvent.setup();
  start({ refusal: new ConnectError("too many", Code.ResourceExhausted) });
  const dialog = await makeKey(user);
  await user.type(dialog.getByLabelText("Your password"), "wrong{Enter}");
  expect((await dialog.findByRole("alert")).textContent).toContain("Wait a minute");
});

test("whoever calls it off keeps the form as it was", async () => {
  const user = userEvent.setup();
  const { asked } = start();
  const dialog = await makeKey(user);
  await user.click(dialog.getByRole("button", { name: "Cancel" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Nothing was changed. You didn't confirm who you are.");
  expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Perimeter firewall");
  expect(asked).toHaveLength(1);
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "Make the key" })));
  // And can try again.
  await user.click(screen.getByRole("button", { name: "Make the key" }));
  await screen.findByRole("dialog");
});

test("it asks once, and if that isn't enough, the server's words are on the page", async () => {
  const user = userEvent.setup();
  const { asked } = start({ again: true });
  await makeKey(user);
  await user.keyboard("right{Enter}");
  expect((await screen.findByRole("alert")).textContent).toBe("Making a lookup key takes your password again.");
  expect(asked).toHaveLength(2);
  expect(screen.queryByRole("dialog")).toBeNull();
});

describe("without a password here", () => {
  /** Somebody who signs in through the provider, and a window that a test speaks for. */
  function away({ opens = true, fails }: { opens?: boolean; fails?: unknown } = {}) {
    const app = start({ refuse: needed(ConfirmationNeeded_With.PROVIDER), provider: "Example ID" });
    const back: string[] = [];
    app.auth.startConfirm = async (returnTo) => {
      if (fails) throw fails;
      back.push(returnTo);
      return "https://login.example.com/authorize";
    };
    app.beside.mockImplementation(async (address) => {
      const to = await address();
      return opens ? undefined : to;
    });
    /** What the window says once somebody is back in it. */
    const ends = (result: string, path = back.at(-1)!, mark?: Mark) => {
      if (result === "confirmed") app.confirmed();
      const url = new URL(path, "http://x");
      url.searchParams.set("result", result);
      tellOf(tripAt(url, mark)!);
    };
    /** Which trip the window was opened for. */
    const mark = () => app.beside.mock.lastCall![1];
    return { ...app, back, ends, mark };
  }

  test("they sign in at the provider again, in another window, and it goes on by itself", async () => {
    const user = userEvent.setup();
    const { asked, back, ends } = away();
    const dialog = await makeKey(user);
    expect(dialog.getByText("A lookup key goes on working after you've signed out, for anybody who has it, so this takes a fresh sign-in.")).toBeTruthy();
    expect(dialog.queryByLabelText("Your password")).toBeNull();
    await user.keyboard("{Enter}"); // the button has the focus already
    expect((await dialog.findByRole("status")).textContent).toBe("Sign in at Example ID, in the other window. After that, the key is created here.");
    expect(back).toEqual([expect.stringMatching(/^\/confirmed\?trip=\w+$/)]);
    ends("confirmed");
    await screen.findByText("Made Perimeter firewall");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(asked).toEqual(["Perimeter firewall", "Perimeter firewall"]);
  });

  test("a browser that opens no window gets a link", async () => {
    const user = userEvent.setup();
    away({ opens: false });
    const dialog = await makeKey(user);
    await user.click(dialog.getByRole("button", { name: "Sign in at Example ID" }));
    const link = await dialog.findByRole("link", { name: "Go to Example ID" });
    expect([link.getAttribute("href"), link.getAttribute("rel")]).toEqual(["https://login.example.com/authorize", "noopener"]);
  });

  test.each([
    ["cancelled", "You didn't finish signing in at Example ID."],
    ["unclear_groups", "Example ID didn't say which groups you're in. Your role here depends on them, so you can't go on. Ask an administrator, or whoever looks after Example ID."],
    ["fewer_rights", "Your groups give you less here than before, so you've been signed out. Sign in again to go on with what you have now."],
    ["another_person", "Somebody else signed in at Example ID. It has to be whoever you are here."],
    ["<b>new</b>", "That didn't work. Try again."],
  ])("what went wrong there is said here, and they can try again: %s", async (result, words) => {
    const user = userEvent.setup();
    const { ends, back, asked } = away();
    const dialog = await makeKey(user);
    await user.keyboard("{Enter}");
    await dialog.findByRole("status");
    ends(result);
    expect((await dialog.findByRole("alert")).textContent).toBe(words);
    expect(asked).toHaveLength(1); // nothing went on
    const again = dialog.getByRole("button", { name: "Sign in at Example ID" });
    await waitFor(() => expect(document.activeElement).toBe(again));
    await user.click(again);
    await waitFor(() => expect(back).toHaveLength(2));
    ends("confirmed");
    await screen.findByText("Made Perimeter firewall");
  });

  test("if the provider can't prove it, there's no point in trying again", async () => {
    const user = userEvent.setup();
    const { ends } = away();
    const dialog = await makeKey(user);
    await user.keyboard("{Enter}");
    await dialog.findByRole("status");
    ends("not_fresh");
    expect((await dialog.findByRole("alert")).textContent).toContain("Example ID let you through without asking");
    expect(dialog.getAllByRole("listitem")).toHaveLength(2);
    expect(dialog.queryByRole("button", { name: /Sign in/ })).toBeNull();
  });

  test("whoever comes back too late hears it here, and can go again", async () => {
    const user = userEvent.setup();
    const { ends, mark, back, asked } = away();
    const dialog = await makeKey(user);
    await user.keyboard("{Enter}");
    await dialog.findByRole("status");
    // By then, the server doesn't know what the trip was for, and leads to the sign-in.
    ends("expired", "/sign-in", mark());
    expect((await dialog.findByRole("alert")).textContent).toBe("That took longer than ten minutes, or the page was opened twice. Try again.");
    expect(asked).toHaveLength(1);
    await user.click(dialog.getByRole("button", { name: "Sign in at Example ID" }));
    await waitFor(() => expect(back).toHaveLength(2));
    ends("confirmed");
    await screen.findByText("Made Perimeter firewall");
  });

  test("a second tab that confirms it has done so for this one too", async () => {
    const user = userEvent.setup();
    const { ends, back, asked } = away();
    const dialog = await makeKey(user);
    ends("cancelled", "/confirmed?trip=other");
    ends("expired", "/sign-in", { id: "other", provider: "" });
    await new Promise((done) => setTimeout(done, 50));
    expect(dialog.queryByRole("alert")).toBeNull();
    // It's the same session, so there's nothing left to ask here.
    ends("confirmed", "/confirmed?trip=other");
    await screen.findByText("Made Perimeter firewall");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect([back, asked]).toEqual([[], ["Perimeter firewall", "Perimeter firewall"]]);
  });

  test("another window's trouble isn't this one's, and one that nobody can tell from others isn't either", async () => {
    const user = userEvent.setup();
    const { ends } = away();
    const dialog = await makeKey(user);
    ends("expired", "/sign-in"); // nobody has gone anywhere yet
    await user.keyboard("{Enter}");
    await dialog.findByRole("status");
    ends("cancelled", "/confirmed?trip=other");
    ends("expired", "/sign-in", { id: "other", provider: "" });
    await new Promise((done) => setTimeout(done, 50));
    expect(dialog.queryByRole("alert")).toBeNull();
    ends("expired", "/sign-in");
    await new Promise((done) => setTimeout(done, 50));
    expect(dialog.queryByRole("alert")).toBeNull();
    expect(dialog.getByRole("button", { name: "Open it again" })).toBeTruthy();
  });

  test("a provider that can't be reached says so", async () => {
    const user = userEvent.setup();
    away({ fails: new ConnectError("the provider can't be reached", Code.Unavailable) });
    const dialog = await makeKey(user);
    await user.keyboard("{Enter}");
    expect((await dialog.findByRole("alert")).textContent).toContain("The provider can't be reached.");
    expect(dialog.getByRole("button", { name: "Sign in at Example ID" })).toBeTruthy();
  });
});

test("a session that ends meanwhile leaves no question behind", async () => {
  const user = userEvent.setup();
  const { app } = start();
  await makeKey(user);
  act(() => app.endSession());
  await screen.findByRole("heading", { name: "Sign in" });
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("a click beside the question doesn't call it off: it may only be meant for the window", async () => {
  const user = userEvent.setup();
  start();
  await makeKey(user);
  await user.click(screen.getByRole("dialog"));
  expect(screen.getByRole("dialog", { name: "Is it still you?" })).toBeTruthy();
});

describe("a link instead of a window", () => {
  const trip = { id: "a b", provider: "Example ID" };
  const at = (link: string) => new URL(link, "http://x");

  test("leads through a page of ours, which marks the window like the others", () => {
    const link = linkFor(trip, "https://login.example.com/authorize?state=1");
    // Nobody can make one that leads from here to wherever they like.
    expect(link).toBe("/confirming?trip=a%20b");
    expect(throughGate(at(link), window)).toBe("https://login.example.com/authorize?state=1");
    // Coming back too late, it's still known which one waits, and what the provider is called.
    expect(tripAt(at("/sign-in?result=expired"), takeMark())).toEqual({ id: "a b", result: "expired", provider: "Example ID" });
  });

  test("has the window know what it was for when it's back, whichever way that was", () => {
    const out = () => arrival(at(linkFor(trip, "https://login.example.com/authorize")), window);
    expect(out()).toEqual({ goTo: "https://login.example.com/authorize", only: true });
    expect(arrival(at("/sign-in?result=expired"), window)).toEqual({ trip: { id: "a b", result: "expired", provider: "Example ID" }, only: true });
    out();
    expect(arrival(at("/confirmed?trip=a%20b&result=cancelled"), window)).toEqual({ trip: { id: "a b", result: "cancelled", provider: "Example ID" }, only: true });
    // Somebody who follows the link again is told so, and doesn't get all of the app in there.
    expect(arrival(at("/confirming?trip=a%20b"), window)).toEqual({ trip: { id: "", result: "used" }, only: true });
    // Without a mark, it's the window that somebody signs in with, or just works in.
    expect(arrival(at("/sign-in?result=expired"), window).only).toBe(false);
    expect(arrival(at("/settings"), window)).toEqual({ trip: undefined, only: false });
  });

  test("works once, and nothing else is one", () => {
    const link = linkFor(trip, "https://login.example.com/authorize");
    throughGate(at(link), window);
    expect(throughGate(at(link), window)).toBeNull();
    expect(throughGate(at("/confirming?trip=x&to=https://evil.example"), window)).toBeNull();
    expect(throughGate(at("/settings"), window)).toBeUndefined();
  });

  test("goes there directly if the browser keeps nothing", () => {
    const blocked = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
    expect(linkFor(trip, "https://login.example.com/authorize")).toBe("https://login.example.com/authorize");
    blocked.mockRestore();
  });
});

describe("around the calls", () => {
  function Calls({ onResult }: { onResult(results: PromiseSettledResult<unknown>[]): void }) {
    const { transport } = useServices();
    const client = createClient(UserService, transport);
    return (
      <button type="button" onClick={() => void Promise.allSettled([client.enableUser({ userId: "a" }), client.enableUser({ userId: "b" })]).then(onResult)}>
        Both
      </button>
    );
  }

  test("several at once are one question", async () => {
    const user = userEvent.setup();
    let confirmed = false;
    const auth = fakeAuth({ signedIn: {} });
    vi.spyOn(auth, "confirm").mockImplementation(async () => void (confirmed = true));
    const results: PromiseSettledResult<unknown>[][] = [];
    const transport = createRouterTransport(({ service }) =>
      service(UserService, {
        enableUser({ userId }) {
          if (!confirmed) throw needed();
          return { user: { userId } };
        },
      }),
    );
    renderApp([page("/", () => <Calls onResult={(r) => results.push(r)} />)], { auth, transport });
    await user.click(await screen.findByRole("button", { name: "Both" }));
    expect(await screen.findAllByRole("dialog")).toHaveLength(1);
    expect(screen.getByText(/^Whoever has that account can sign in after you/)).toBeTruthy();
    await user.keyboard("right{Enter}");
    await waitFor(() => expect(results).toHaveLength(1));
    expect(results[0]!.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  test("any other failure is only a failure", async () => {
    const user = userEvent.setup();
    const results: PromiseSettledResult<unknown>[][] = [];
    const transport = createRouterTransport(({ service }) =>
      service(UserService, {
        enableUser() {
          throw new ConnectError("somebody else has that username by now", Code.AlreadyExists);
        },
      }),
    );
    renderApp([page("/", () => <Calls onResult={(r) => results.push(r)} />)], { transport });
    await user.click(await screen.findByRole("button", { name: "Both" }));
    await waitFor(() => expect(results).toHaveLength(1));
    expect(results[0]!.map((r) => (r.status === "rejected" ? (r.reason as ConnectError).code : r.status))).toEqual([Code.AlreadyExists, Code.AlreadyExists]);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("with the password of a directory", () => {
  const campus = { id: "dir_1", name: "Campus", issuer: "ldap:5a80c06f" };
  const why = "making a lookup key takes your password in the directory again";
  /** Somebody who signs in with Campus, and has no password here. */
  function linked(refusal: ConnectError) {
    const auth = fakeAuth({ signedIn: { username: "r.fern", link: { issuer: campus.issuer, since: new Date() } }, directories: [campus] });
    let confirmed = false;
    const confirm = vi.spyOn(auth, "confirm").mockImplementation(async (password) => {
      if (password === "wrong") throw refusal;
      confirmed = true;
    });
    const startConfirm = vi.spyOn(auth, "startConfirm");
    const transport = createRouterTransport(({ service }) =>
      service(LookupKeyService, {
        createLookupKey({ name }) {
          if (!confirmed) throw needed(ConfirmationNeeded_With.DIRECTORY, why);
          return { key: { name } };
        },
      }),
    );
    renderApp([page("/", MakesAKey)], { auth, transport });
    return { confirm, startConfirm };
  }

  test("it says which password it is, and goes on by itself", async () => {
    const user = userEvent.setup();
    const { confirm, startConfirm } = linked(new ConnectError("that isn't it", Code.PermissionDenied));
    const dialog = await makeKey(user);
    expect(dialog.getByText(/so this takes your password once more\.$/)).toBeTruthy();
    const password = dialog.getByLabelText<HTMLInputElement>("Your password in Campus");
    expect(document.activeElement).toBe(password);
    expect(dialog.queryByLabelText("Your password")).toBeNull();
    await user.type(password, "wrong{Enter}");
    expect((await dialog.findByRole("alert")).textContent).toBe("That isn't your password in Campus, or it can't sign you in right now.");
    expect(password.value).toBe("");
    await user.type(password, "right{Enter}");
    await screen.findByText("Made Perimeter firewall");
    expect(confirm).toHaveBeenLastCalledWith("right");
    expect(startConfirm).not.toHaveBeenCalled();
  });

  test("a directory that can't be asked isn't a wrong password", async () => {
    const user = userEvent.setup();
    linked(new ConnectError("the directory can't be asked right now; the server's log says why", Code.Unavailable));
    const dialog = await makeKey(user);
    await user.type(dialog.getByLabelText("Your password in Campus"), "wrong{Enter}");
    expect((await dialog.findByRole("alert")).textContent).toMatch(/^the directory can't be asked right now/i);
  });
});
