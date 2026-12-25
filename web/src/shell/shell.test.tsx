import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { NotificationService } from "../gen/panoptes/api/v1/notification_pb";
import { fakeAuth, page, renderApp } from "../test/render";
import { TopBar } from "./TopBar";
import { useTitle } from "./useTitle";

beforeEach(() => {
  document.documentElement.dataset.theme = "dark";
});
afterEach(() => vi.restoreAllMocks());

const Home = () => <h1>Home</h1>;

test("pages that ask for a link get one, in their order", async () => {
  renderApp([
    page("/", Home),
    page("/settings", Home, { label: "Settings", order: 9 }),
    page("/monitor", Home, { label: "Monitor", order: 2 }),
  ]);
  const nav = await screen.findByRole("navigation", { name: "Sections" });
  expect(within(nav).getAllByRole("link").map((a) => a.textContent)).toEqual(["Monitor", "Settings"]);
});

test("a link leads where the page says, and is marked anywhere below that", async () => {
  renderApp([page("/settings/*", Home, { label: "Settings", to: "/settings", order: 1 })], { at: "/settings/people" });
  const link = await screen.findByRole("link", { name: "Settings" });
  expect(link.getAttribute("href")).toBe("/settings");
  expect(link.getAttribute("aria-current")).toBe("page");
});

test("the account is behind its name, until something else is clicked", async () => {
  const user = userEvent.setup();
  const app = renderApp([page("/", Home), page("/settings/*", Home)]);
  const name = await screen.findByRole("button", { name: "sam" });
  expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  await user.click(name);
  expect(name.getAttribute("aria-expanded")).toBe("true");
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  expect(document.activeElement).toBe(name);
  await user.click(name);
  await user.click(screen.getByRole("heading", { name: "Home" }));
  expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  await user.click(name);
  await user.click(screen.getByRole("link", { name: "Your account" }));
  expect(app.location()).toBe("/settings/account");
  await waitFor(() => expect(screen.queryByRole("link", { name: "Your account" })).toBeNull());
});

test("on a phone, one button has the pages and the account", async () => {
  const user = userEvent.setup();
  renderApp([page("/", Home), page("/map", Home, { label: "Map", order: 1 })]);
  const menu = await screen.findByRole("button", { name: "Menu" });
  await user.click(menu);
  const sheet = document.getElementById(menu.getAttribute("aria-controls")!)!;
  expect(within(sheet).getByRole("link", { name: "Map" })).toBeTruthy();
  expect(within(sheet).getByRole("button", { name: "Sign out" })).toBeTruthy();
  await user.click(menu);
  expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
});

test("a page can put its own controls in the header", async () => {
  const Search = () => (
    <TopBar>
      <input aria-label="Query" />
    </TopBar>
  );
  renderApp([page("/", Search)]);
  const query = await screen.findByLabelText("Query");
  expect(screen.getByRole("banner").contains(query)).toBe(true);
});

test("an address without a page leads back to the search", async () => {
  renderApp([page("/", Home)], { at: "/nowhere" });
  const link = await screen.findByRole("link", { name: "Search your devices" });
  expect(link.getAttribute("href")).toBe("/");
});

test("a page that crashes leaves the header working", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const Broken = () => {
    throw new Error("a bug");
  };
  renderApp([page("/", Broken)]);
  expect((await screen.findByRole("alert")).textContent).toContain("This page stopped working");
  expect(screen.getByRole("link", { name: "Panoptes home" })).toBeTruthy();
});

test("the theme switch changes the theme and names the other one", async () => {
  const user = userEvent.setup();
  renderApp([page("/", Home)]);
  await user.click(await screen.findByRole("button", { name: "sam" }));
  await user.click(screen.getByRole("button", { name: "Use the light theme" }));
  expect(document.documentElement.dataset.theme).toBe("light");
  await user.click(screen.getByRole("button", { name: "Use the dark theme" }));
  expect(document.documentElement.dataset.theme).toBe("dark");
});

test("a server that can't say who is signed in can be asked again", async () => {
  const user = userEvent.setup();
  const auth = fakeAuth({ signedIn: { username: "sam" } });
  const state = vi.spyOn(auth, "state").mockRejectedValueOnce(new ConnectError("no store", Code.Internal));
  renderApp([page("/", Home)], { auth });

  await user.click(await screen.findByRole("button", { name: "Try again" }));
  await screen.findByRole("heading", { name: "Home" });
  expect(state).toHaveBeenCalledTimes(2);
});

test("hostile text in a title or a username stays visible", async () => {
  const Titled = () => {
    useTitle("nas\u202egnp.exe");
    return <h1>Titled</h1>;
  };
  renderApp([page("/", Titled)], { auth: fakeAuth({ signedIn: { username: "<b>sam</b>" } }) });
  await screen.findByRole("heading", { name: "Titled" });
  expect(document.title).toBe("nas\\u202egnp.exe – Panoptes");
  expect(within(screen.getByRole("banner")).getByText("<b>sam</b>")).toBeTruthy();
});

describe("if no channel for alerts works", () => {
  const server = (since?: Date) =>
    createRouterTransport(({ service }) =>
      service(NotificationService, { getAlertsState: () => ({ unheardSince: since && timestampFromDate(since) }) }),
    );
  const hours = (n: number) => new Date(Date.now() - n * 3_600_000);

  test("every page says so, and leads administrators to the channels", async () => {
    renderApp([page("/map", Home)], { at: "/map", transport: server(hours(3)) });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Alerts reach nobody. Nothing has got through any channel for 3 hours. See what's wrong");
    expect(within(alert).getByRole("link").getAttribute("href")).toBe("/monitor/channels");
  });

  test("whoever can't change that knows whom to tell", async () => {
    renderApp([page("/", Home)], { auth: fakeAuth({ signedIn: { role: "member" } }), transport: server(hours(48)) });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("for 2 days. Please tell an administrator.");
    expect(within(alert).queryByRole("link")).toBeNull();
  });

  test("and otherwise there's nothing about it", async () => {
    let asked = 0;
    renderApp([page("/", Home)], {
      transport: createRouterTransport(({ service }) =>
        service(NotificationService, {
          getAlertsState() {
            asked++;
            return {};
          },
        }),
      ),
    });
    await screen.findByRole("heading", { name: "Home" });
    await waitFor(() => expect(asked).toBe(1));
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
