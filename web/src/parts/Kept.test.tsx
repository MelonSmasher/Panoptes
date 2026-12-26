import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test } from "vitest";
import { TextField } from "./fields";
import { Form } from "./Form";
import { Keep, useForms } from "./Kept";
import { Entries, Entry } from "./Section";

afterEach(cleanup);

function List({ names, submit = async () => {} }: { names: string[]; submit?: () => Promise<unknown> }) {
  return (
    <Entries empty={<p>Nothing here</p>}>
      {names.map((name) => (
        <Entry
          key={name}
          name={name}
          actions={[
            { name: "Edit", panel: (close) => <Form action="Save" busyAction="Saving…" onCancel={close} submit={async () => { await submit(); close(); }}><TextField label="Name" name="name" /></Form> },
            { name: "Delete", panel: (close) => <Form action="Delete it" busyAction="Deleting…" danger onCancel={close} submit={submit} /> },
          ]}
        >
          {null}
        </Entry>
      ))}
    </Entries>
  );
}

const headings = () => screen.queryAllByRole("heading").map((h) => h.textContent);

test("what somebody has typed stays, where it was, if the thing is gone from the list", async () => {
  const user = userEvent.setup();
  const { rerender } = render(<List names={["a", "b", "c"]} />);
  await user.click(screen.getByRole("button", { name: "Edit b" }));
  await user.type(screen.getByLabelText("Name"), "typed");
  rerender(<List names={["a", "c"]} />);
  expect(headings()).toEqual(["a", "b", "c"]);
  expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("typed");
  expect(screen.getByRole("alert").textContent).toBe("This is gone now.");
  // The list is drawn again every few seconds, and the others can go too.
  rerender(<List names={["c"]} />);
  rerender(<List names={[]} />);
  expect(headings()).toEqual(["b"]);
  expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("typed");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(headings()).toEqual([]);
  expect(screen.getByText("Nothing here")).toBeTruthy();
});

/** A form in something that's kept, in something else that is. */
function Nested({ gone, inner = false }: { gone: boolean; inner?: boolean }) {
  const [forms, onForms] = useForms();
  const [, onInner] = useForms();
  if (gone && forms === 0) return <p>Nothing here</p>;
  return (
    <Keep onForms={onForms} gone={gone}>
      <Keep onForms={onInner} gone={inner}>
        <Form action="Save" busyAction="Saving…" submit={async () => {}} />
      </Keep>
    </Keep>
  );
}

test("what's in something that's gone is gone too, whatever there is in between", () => {
  const { rerender } = render(<Nested gone={false} />);
  expect(screen.queryByRole("alert")).toBeNull();
  rerender(<Nested gone />);
  expect(screen.getByRole("alert").textContent).toMatch(/^This is gone now/);
  rerender(<Nested gone={false} inner />);
  expect(screen.getByRole("alert").textContent).toMatch(/^This is gone now/);
});

test("if it comes back, it's one thing again", async () => {
  const user = userEvent.setup();
  const { rerender } = render(<List names={["a", "b"]} />);
  await user.click(screen.getByRole("button", { name: "Edit b" }));
  await user.type(screen.getByLabelText("Name"), "typed");
  rerender(<List names={["a"]} />);
  rerender(<List names={["a", "b"]} />);
  expect(headings()).toEqual(["a", "b"]);
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("typed");
});

test("without a form, or with one that only deletes, a thing goes when it's gone", async () => {
  const user = userEvent.setup();
  const { rerender } = render(<List names={["a", "b"]} />);
  await user.click(screen.getByRole("button", { name: "Delete b" }));
  rerender(<List names={[]} />);
  expect(headings()).toEqual([]);
});

test("nobody is told that it's gone while their own change is on its way", async () => {
  const user = userEvent.setup();
  let finish = () => {};
  const submit = () => new Promise<void>((resolve) => (finish = resolve));
  const { rerender } = render(<List names={["a"]} submit={submit} />);
  await user.click(screen.getByRole("button", { name: "Edit a" }));
  await user.click(screen.getByRole("button", { name: "Save" }));
  rerender(<List names={[]} submit={submit} />);
  expect(screen.queryByRole("alert")).toBeNull();
  finish();
  await screen.findByText("Nothing here");
});
