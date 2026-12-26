import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { renderSettings } from "../testing";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

const part = (name: string) => screen.findByRole("region", { name });

test("policies, computers, names and accounts can each be decided", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/whose");
  const policies = await part("Policies for personal devices");
  const staff = within(policies).getByRole("heading", { name: "Staff" }).closest("li")!;
  expect(staff.textContent).toContain("Doesn't say whose a device is.");
  expect(staff.textContent).toContain("96 devices and 71 people in the last 90 days, last today, through East");
  await user.click(within(staff).getByRole("button", { name: /^Mark as personal/ }));
  // First, it says what that changes.
  expect(await screen.findByText(/become personal, most of all: 28 mobile phones, 11 computers, 2 of an unknown kind/)).toBeTruthy();
  expect(screen.getByText(/only ever use this policy become personal, too/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Mark it" }));
  await screen.findByText(/Devices that only use that policy are personal now/);
  expect(within(within(await part("Policies for personal devices")).getByRole("heading", { name: "Staff" }).closest("li")!).getByText("Only for personal devices.")).toBeTruthy();

  const computers = await part("Computers of the domain");
  expect(computers.textContent).toContain("Yes, only the company's. sam said so 12 days ago. 58 computers have signed in so far.");
  expect(computers.textContent).toContain("ms-DS-MachineAccountQuota");
  expect(computers.textContent).toContain("somebody may add computers to one of the domain's units");
  await user.click(within(computers).getByRole("button", { name: /Others, too/ }));
  await screen.findByText(/A computer of the domain doesn't say whose it is/);
  expect((await part("Computers of the domain")).textContent).toContain("No, others are, too.");

  const names = await part("Devices with a computer's name");
  expect(within(names).getByRole("button", { name: "They're the company's" })).toHaveProperty("disabled", true);
  await user.click(within(names).getByRole("checkbox", { name: /PC-042/ }));
  await user.click(within(names).getByRole("button", { name: "1 is the company's" }));
  await screen.findByText("1 device is the company's now.");
  // Nobody has checked those names, so they can't all be confirmed with one click. And one can go for good.
  expect(within(await part("Devices with a computer's name")).queryByRole("button", { name: "Choose all" })).toBeNull();
  // It only takes names off the list, and says nothing about whose the devices are. So that's what it's called.
  expect(within(await part("Devices with a computer's name")).getByRole("button", { name: "Don't offer these again" })).toBeTruthy();
  await user.click(within(await part("Devices with a computer's name")).getByRole("checkbox", { name: /PC-043/ }));
  await user.click(within(await part("Devices with a computer's name")).getByRole("button", { name: "Don't offer this one again" }));
  await screen.findByText(/1 name won't be offered again/);
  expect((await part("Devices with a computer's name")).textContent).not.toContain("PC-043");

  const accounts = await part("Accounts to leave out");
  expect(accounts.textContent).toContain("On 14 devices in the last week, such as prn-accounts, prn-labels");
  await user.click(within(accounts).getByRole("button", { name: /^Leave it out.*copier/ }));
  await screen.findByText(/That account doesn't count any more/);
  // Any other account can be found, however few devices it's on.
  await user.type(within(accounts).getByLabelText("Find an account"), "LEE");
  const lee = (await within(accounts).findByRole("heading", { name: "EXAMPLE\\lee" })).closest("li")!;
  expect(within(accounts).queryByRole("heading", { name: "EXAMPLE\\copier" })).toBeNull();
  await user.click(within(lee).getByRole("button", { name: /^Leave it out/ }));
  expect(await within(accounts).findByText("Left out.")).toBeTruthy();
});

test("has nothing for axe to find", async () => {
  renderSettings("/settings/whose");
  await part("Policies for personal devices");
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations).toEqual([]);
});
