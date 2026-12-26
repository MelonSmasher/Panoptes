import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleMonitor } from "../data/sample";
import type { Delivery } from "../data/types";
import { renderMonitor } from "../testing";

const failure: Delivery = {
  alertId: "a",
  channel: { id: "c", name: "On call" },
  target: "",
  title: "New device: x",
  digest: false,
  state: "failed",
  created: new Date(),
  attempts: 14,
  statusCode: 502,
  error: "",
};

/** The rows of the log, which come after the parts of the area. */
const rows = async () => within((await screen.findAllByRole("region"))[0]!.parentElement!).getAllByRole("listitem");

test("says what was sent, where to, and what became of it", async () => {
  renderMonitor("/monitor/sent");
  const texts = (await rows()).map((li) => li.textContent);
  expect(texts[0]).toMatch(/Unknown DHCP server: 192\.0\.2\.66Through On callFailed 3 times: the answer was 502 Bad Gateway\. The next try is in \d+ minutesTrying again$/);
  expect(texts[1]).toMatch(/Unknown DHCP server: 192\.0\.2\.66Through Network room to !kitchen:example\.comDelivered$/);
  expect(texts.find((t) => t!.includes("New device: cam-aisle-7"))).toMatch(/Its channel was changed or deleted before it got there\.Dropped$/);
  expect(texts.some((t) => t!.includes("3 new devices with randomized addresses (a digest)"))).toBe(true);
});

test("can be narrowed to a channel and to what went wrong, in the address", async () => {
  const user = userEvent.setup();
  const app = renderMonitor("/monitor/sent?state=failed");
  await screen.findByRole("button", { name: /^Try again/ });
  expect(await rows()).toHaveLength(1);
  await user.selectOptions(screen.getByLabelText("What became of it"), "Anything");
  await user.selectOptions(await screen.findByLabelText("Channel"), "Front desk");
  await waitFor(async () => expect((await rows()).every((li) => li.textContent!.includes("Through Front desk"))).toBe(true));
  expect(app.location()).toBe("/monitor/sent?channel=channel_mail");
});

test("a state that doesn't exist asks for everything", async () => {
  const deliveries = vi.fn(createSampleMonitor().deliveries);
  renderMonitor("/monitor/sent?state=constructor", { api: { deliveries } });
  await rows();
  expect(deliveries.mock.calls[0]![0]).toEqual({});
});

test("what was given up on can be tried again", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/sent?state=failed");
  await user.click(await screen.findByRole("button", { name: "Try again IP address conflict: 192.0.2.52" }));
  await screen.findByText("Trying again to deliver “IP address conflict: 192.0.2.52”.");
  await screen.findByRole("heading", { name: "No alerts match these filters" });
  await user.click(screen.getByRole("button", { name: "Clear filters" }));
  await waitFor(() => expect(screen.queryByRole("heading", { name: "No alerts match these filters" })).toBeNull());
});

test("older ones come on request", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/sent", {
    api: {
      deliveries: async (_, cursor) =>
        cursor ? { deliveries: [{ ...failure, alertId: "b", title: "older" }] } : { deliveries: [failure], next: "c2" },
    },
  });
  await user.click(await screen.findByRole("button", { name: "Show earlier alerts" }));
  await screen.findByText("older", { selector: "strong *" });
  expect(await rows()).toHaveLength(2);
  expect(screen.queryByRole("button", { name: "Show earlier alerts" })).toBeNull();
});

test("without an answer to explain it, the status has to do", async () => {
  renderMonitor("/monitor/sent", { api: { deliveries: async () => ({ deliveries: [failure] }) } });
  expect((await screen.findByText(/^Given up on after/)).textContent).toBe("Given up on after 14 attempts: the answer was 502");
});

test("what the other side answers is only text", async () => {
  const evil = "<script>alert(1)</script>\u202e";
  renderMonitor("/monitor/sent", {
    api: { deliveries: async () => ({ deliveries: [{ ...failure, channel: { id: "c", name: evil }, target: evil, title: evil, error: evil }] }) },
  });
  await screen.findByText(/^Given up on after/);
  expect(document.querySelector("main script")).toBeNull();
  expect(document.body.textContent).not.toContain("\u202e");
});

test("an empty log explains when alerts appear", async () => {
  renderMonitor("/monitor/sent", { api: { deliveries: async () => ({ deliveries: [] }) } });
  await screen.findByText(/Alerts appear here once a channel/);
});
