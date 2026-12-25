import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleMonitor } from "../data/sample";
import { renderMonitor } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

function setUp() {
  const sample = createSampleMonitor();
  const createChannel = vi.fn(sample.createChannel);
  const updateChannel = vi.fn(sample.updateChannel);
  return { api: { ...sample, createChannel, updateChannel }, createChannel, updateChannel };
}

test("says where each channel leads, and how it's doing", async () => {
  renderMonitor("/monitor/channels");
  expect((await row("Front desk")).textContent).toContain("E-mail to desk@example.com and sam@example.com, through mail.example.com");
  expect((await row("Network room")).textContent).toContain("Encrypted messages in a Matrix room, for @sam:example.com and @robin:example.com");
  expect((await row("On call")).textContent).toContain("Nothing has got through for 5 hours: the answer was 502 Bad Gateway");
});

describe("adding one", () => {
  test("a webhook, with a secret that Panoptes makes up", async () => {
    const user = userEvent.setup();
    const { api, createChannel } = setUp();
    renderMonitor("/monitor/channels/add", { api });
    await user.type(await screen.findByLabelText("Name"), "Chat bridge");
    await user.type(screen.getByLabelText("URL"), "https://chat.example.com/hook");
    await user.click(screen.getByRole("button", { name: "Make one up" }));
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    await screen.findByText(/^Added Chat bridge\. Send a test/);
    const [settings, secret] = createChannel.mock.calls[0]!;
    expect(settings).toEqual({ name: "Chat bridge", enabled: true, target: { kind: "webhook", url: "https://chat.example.com/hook", plainHttp: false } });
    expect(secret.length).toBeGreaterThanOrEqual(16);
    // It isn't anywhere on the page after that.
    expect(document.body.innerHTML).not.toContain(secret);
  });

  test("a webhook without encryption has to be allowed", async () => {
    const user = userEvent.setup();
    const { api, createChannel } = setUp();
    renderMonitor("/monitor/channels/add", { api });
    await user.type(await screen.findByLabelText("Name"), "x");
    await user.type(screen.getByLabelText("URL"), "http://192.0.2.7/hook");
    await user.type(screen.getByLabelText("Secret to sign with"), "0123456789abcdef");
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    expect((await screen.findByRole("alert")).textContent).toContain("unless you allow plain HTTP");
    await user.click(screen.getByLabelText("Allow plain HTTP"));
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    await waitFor(() => expect(createChannel).toHaveBeenCalled());
    expect(createChannel.mock.calls[0]![0].target).toMatchObject({ plainHttp: true });
  });

  test("e-mail", async () => {
    const user = userEvent.setup();
    const { api, createChannel } = setUp();
    renderMonitor("/monitor/channels/add", { api });
    await user.selectOptions(await screen.findByLabelText("Kind"), "E-mail");
    await user.type(screen.getByLabelText("Name"), "Everyone");
    await user.type(screen.getByLabelText("To"), "a@example.com{Enter}b@example.com");
    await user.type(screen.getByLabelText("From"), "Panoptes <panoptes@example.com>");
    await user.type(screen.getByLabelText("Mail server"), "mail.example.com");
    await user.clear(screen.getByLabelText("Port"));
    await user.type(screen.getByLabelText("Port"), "587");
    await user.selectOptions(screen.getByLabelText("Encryption"), "STARTTLS, mostly on port 587");
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    await waitFor(() => expect(createChannel).toHaveBeenCalled());
    expect(createChannel.mock.calls[0]).toEqual([
      {
        name: "Everyone",
        enabled: true,
        target: {
          kind: "email",
          host: "mail.example.com",
          port: 587,
          security: "starttls",
          username: "",
          from: "Panoptes <panoptes@example.com>",
          recipients: ["a@example.com", "b@example.com"],
        },
      },
      "",
    ]);
  });

  test("a Matrix room, with the server's objections in its words", async () => {
    const user = userEvent.setup();
    const { api, createChannel } = setUp();
    renderMonitor("/monitor/channels/add", { api });
    await user.selectOptions(await screen.findByLabelText("Kind"), "Matrix");
    await user.type(screen.getByLabelText("Name"), "Room");
    await user.type(screen.getByLabelText("Rooms"), "#kitchen:example.com");
    await user.type(screen.getByLabelText("Who can read the alerts"), "@sam:example.com");
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    expect((await screen.findByRole("alert")).textContent).toContain("A room has to be given by its ID");
    await user.clear(screen.getByLabelText("Rooms"));
    await user.type(screen.getByLabelText("Rooms"), "!abc:example.com");
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    await screen.findByText(/^Added Room/);
    expect(createChannel.mock.calls.at(-1)![0].target).toEqual({ kind: "matrix", rooms: ["!abc:example.com"], allowedUsers: ["@sam:example.com"] });
  });

  test.each([
    ["Slack", "slack", "Messages in a Slack channel"],
    ["Microsoft Teams", "teams", "Messages in a Teams channel"],
  ])("%s, whose URL is kept like a password", async (label, kind, where) => {
    const user = userEvent.setup();
    const { api, createChannel } = setUp();
    renderMonitor("/monitor/channels/add", { api });
    await user.selectOptions(await screen.findByLabelText("Kind"), label);
    await user.type(screen.getByLabelText("Name"), "Team");
    const url = screen.getByLabelText<HTMLInputElement>("Webhook URL");
    expect([url.type, url.required]).toEqual(["password", true]);
    await user.type(url, " https://hooks.example.com/T0/B0/xyz ");
    await user.click(screen.getByRole("button", { name: "Add the channel" }));
    await screen.findByText(/^Added Team/);
    expect(createChannel.mock.calls[0]).toEqual([{ name: "Team", enabled: true, target: { kind } }, "https://hooks.example.com/T0/B0/xyz"]);
    expect((await row("Team")).textContent).toContain(where);
    expect(document.body.innerHTML).not.toContain("hooks.example.com/T0");
  });
});

describe("editing one", () => {
  test("keeps the secret, which it can't show, unless there's a new one", async () => {
    const user = userEvent.setup();
    const { api, updateChannel } = setUp();
    renderMonitor("/monitor/channels", { api });
    await user.click(await screen.findByRole("button", { name: "Edit On call" }));
    const secret = screen.getByLabelText<HTMLInputElement>("Secret to sign with");
    expect([secret.value, secret.required]).toEqual(["", false]);
    await user.click(screen.getByLabelText("Turned on"));
    await user.click(screen.getByRole("button", { name: "Save the channel" }));
    await screen.findByText("Saved On call.");
    expect(updateChannel.mock.calls[0]!.slice(1)).toEqual([
      { name: "On call", enabled: false, target: { kind: "webhook", url: "https://hooks.example.com/panoptes", plainHttp: false } },
      undefined,
    ]);
    // Off is off, so what's wrong with it doesn't matter.
    const off = await row("On call");
    expect(off.textContent).toContain("Turned off");
    expect(off.textContent).not.toContain("Nothing has got through");
  });
});

test("a test message says what came of it", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/channels");
  await user.click(await screen.findByRole("button", { name: "Send a test Front desk" }));
  await screen.findByText("The test went through. See if it has arrived.");
  await user.click(screen.getByRole("button", { name: "Send a test On call" }));
  expect((await screen.findByRole("alert")).textContent).toBe("The test failed: the answer was 502 Bad Gateway.");
});

test("a test of a Teams channel only says that the workflow has it", async () => {
  const user = userEvent.setup();
  const sample = createSampleMonitor();
  await sample.createChannel({ name: "Team", enabled: true, target: { kind: "teams" } }, "https://hooks.example.com/x");
  renderMonitor("/monitor/channels", { api: sample });
  await user.click(await screen.findByRole("button", { name: "Send a test Team" }));
  await screen.findByText("The workflow took the test. See if it shows up in Teams.");
});

test("deleting one takes its alerts along", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/channels");
  await user.click(await screen.findByRole("button", { name: "Delete Network room" }));
  await user.click(screen.getByRole("button", { name: "Delete the channel" }));
  await screen.findByText("Deleted Network room.");
  expect(screen.queryByRole("heading", { name: "Network room" })).toBeNull();
});

test("alerts that never arrived are counted, and lead to the list of them", async () => {
  renderMonitor("/monitor/channels");
  const link = await screen.findByRole("link", { name: "See what they were" });
  expect(link.parentElement!.textContent).toBe("1 alert never arrived. See what they were");
  expect(link.getAttribute("href")).toBe("/monitor/sent?state=failed");
});
