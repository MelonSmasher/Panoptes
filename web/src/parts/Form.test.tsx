import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { TextField } from "./fields";
import { Form } from "./Form";
import { useOpened } from "./useOpened";

afterEach(cleanup);

interface Settings {
  revision: string;
  name: string;
}

/** A form for settings that are on a server, where somebody else can change them too. */
function Page({ server, latest }: { server: { now: Settings }; latest?: () => Promise<Settings | undefined> }) {
  const opened = useOpened(server.now, latest ?? (async () => server.now), ({ name }) => [{ label: "Name", value: name }]);
  return (
    <Form
      action="Save it"
      busyAction="Saving it…"
      opened={opened}
      onCancel={() => {}}
      submit={async (field) => {
        if (opened.revision() !== server.now.revision) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
        server.now = { revision: `${server.now.revision}+`, name: field("name") };
      }}
    >
      <TextField label="Name" name="name" defaultValue={server.now.name} />
    </Form>
  );
}

test("when somebody else was first, it keeps what was typed, says what's there now, and saves with one more press", async () => {
  const user = userEvent.setup();
  const server = { now: { revision: "1", name: "Lab" } };
  render(<Page server={server} />);
  const name = screen.getByLabelText("Name");
  await user.clear(name);
  await user.type(name, "Mine");
  server.now = { revision: "2", name: "Theirs" };
  await user.click(screen.getByRole("button", { name: "Save it" }));

  expect((await screen.findByRole("alert")).textContent).toBe("This has changed since you opened it.NameTheirs");
  expect((name as HTMLInputElement).value).toBe("Mine");
  expect(server.now.name).toBe("Theirs");
  const again = screen.getByRole("button", { name: "Save mine anyway" });
  await vi.waitFor(() => expect(document.activeElement).toBe(again));

  // And once more meanwhile: nobody writes over what they haven't seen.
  server.now = { revision: "3", name: "Third" };
  await user.click(again);
  expect(await screen.findByText("Third")).toBeTruthy();
  expect(server.now.name).toBe("Third");
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await vi.waitFor(() => expect(server.now.name).toBe("Mine"));
});

test("if it's gone meanwhile, it says that nothing was saved", async () => {
  const user = userEvent.setup();
  const server = { now: { revision: "1", name: "Lab" } };
  render(<Page server={server} latest={async () => undefined} />);
  server.now = { revision: "2", name: "Theirs" };
  await user.click(screen.getByRole("button", { name: "Save it" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Nothing was saved. Somebody has changed this since you opened it.");
});

/** A form with two fields, to see which of them it speaks of. */
function Two({ server }: { server: { now: Settings & { place: string } } }) {
  const opened = useOpened(server.now, async () => server.now, ({ name, place }) => [{ label: "Name", value: name }, { label: "Place", value: place }]);
  const refuse = () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  return <Form action="Save it" busyAction="Saving it…" opened={opened} submit={refuse} />;
}

test("after a second conflict, it still says what the first one changed", async () => {
  const user = userEvent.setup();
  const server = { now: { revision: "1", name: "Lab", place: "Cellar" } };
  render(<Two server={server} />);
  server.now = { revision: "2", name: "Theirs", place: "Cellar" };
  await user.click(screen.getByRole("button", { name: "Save it" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/it\.NameTheirs$/);
  server.now = { revision: "3", name: "Theirs", place: "Attic" };
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await vi.waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/it\.NameTheirsPlaceAttic$/));
  // Somebody puts the name back. What was said about it isn't so any more.
  server.now = { revision: "4", name: "Lab", place: "Attic" };
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await vi.waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/it\.NameLabPlaceAttic$/));
});

test("it doesn't guess at what it can't show, and keeps that after a second conflict", async () => {
  const user = userEvent.setup();
  const server = { now: { revision: "1", name: "Lab", place: "Cellar" } };
  render(<Two server={server} />);
  server.now = { ...server.now, revision: "2" };
  await user.click(screen.getByRole("button", { name: "Save it" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/it\.Something changed that can't be shown here\.$/);
  // A visible change afterwards does not erase that something hidden changed first.
  server.now = { revision: "3", name: "Theirs", place: "Cellar" };
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await vi.waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/it\.NameTheirsSomething else changed that can't be shown here\.$/));
});
