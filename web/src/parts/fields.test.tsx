import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, test } from "vitest";
import { Choice, CodeField, LinesField, TextField } from "./fields";
import { Form } from "./Form";
import { Mistake } from "./useSubmit";
import "../test/render";

const options = (...labels: string[]) => labels.map((label) => ({ value: label, label, hint: `About ${label}` }));

function Chooser({ labels }: { labels: string[] }) {
  const [value, setValue] = useState(labels[0]!);
  return <Choice label="Which" name="which" options={options(...labels)} value={value} onChange={setValue} />;
}

describe("a choice", () => {
  test("of a few short words is in a row, and explains the chosen one", async () => {
    const user = userEvent.setup();
    render(<Chooser labels={["SNMPv3", "SNMPv2c"]} />);
    const group = screen.getByRole("group", { name: "Which" });
    expect(group.className).toContain("pick");
    expect(screen.getByText("About SNMPv3")).toBeTruthy();
    await user.click(screen.getByLabelText("SNMPv2c"));
    expect(screen.getByLabelText<HTMLInputElement>("SNMPv2c").checked).toBe(true);
    expect(screen.queryByText("About SNMPv3")).toBeNull();
    expect(document.getElementById(group.getAttribute("aria-describedby")!)!.textContent).toBe("About SNMPv2c");
  });

  test("of long ones is one below the other, each with its explanation", () => {
    render(<Chooser labels={["Once, when something starts to match", "Again and again, for as long as it matches"]} />);
    expect(screen.getByRole("group", { name: "Which" }).className).toContain("choices");
    expect(screen.getAllByText(/^About/)).toHaveLength(2);
  });

  test("of more than three is a list", async () => {
    const user = userEvent.setup();
    render(<Chooser labels={["a", "b", "c", "d"]} />);
    await user.selectOptions(screen.getByLabelText("Which"), "c");
    expect(screen.getByText("About c")).toBeTruthy();
    expect(screen.queryByRole("radio")).toBeNull();
  });
});

describe("a form that's refused", () => {
  const refuse = (field?: string) => (
    <Form action="Save" busyAction="Saving…" submit={() => Promise.reject(new Mistake("That's <b>wrong</b>.", field))}>
      <TextField label="Name" name="name" hint="Any will do." defaultValue="x" />
      <LinesField label="Ports" name="ports" />
      <CodeField label="Address" name="address" />
    </Form>
  );

  test("says so at the field that it's about, which gets the focus", async () => {
    const user = userEvent.setup();
    const { container } = render(refuse("ports"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    const alert = await screen.findByRole("alert");
    const ports = screen.getByLabelText("Ports");
    expect(alert.textContent).toBe("That's <b>wrong</b>.");
    expect(alert.closest(".field")).toBe(ports.closest(".field"));
    expect(document.activeElement).toBe(ports);
    expect(ports.getAttribute("aria-invalid")).toBe("true");
    expect(ports.getAttribute("aria-describedby")).toBe(alert.id);
    expect(screen.getByLabelText("Name").getAttribute("aria-invalid")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
  });

  test("keeps the field's explanation too", async () => {
    const user = userEvent.setup();
    render(refuse("name"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByRole("alert");
    const about = screen.getByLabelText("Name").getAttribute("aria-describedby")!.split(" ");
    expect(about.map((id) => document.getElementById(id)!.textContent)).toEqual(["That's <b>wrong</b>.", "Any will do."]);
  });

  test.each([undefined, "no-such-field"])("says so above the button if it's about %s", async (field) => {
    const user = userEvent.setup();
    render(refuse(field));
    await user.click(screen.getByRole("button", { name: "Save" }));
    const alert = await screen.findByRole("alert");
    expect(alert.closest(".field")).toBeNull();
    expect(alert.className).toBe("form__error");
  });
});
