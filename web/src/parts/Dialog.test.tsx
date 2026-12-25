import { fireEvent, render, screen } from "@testing-library/react";
import { StrictMode, useState } from "react";
import { expect, test } from "vitest";
import "../test/render"; // for what jsdom lacks
import { Dialog } from "./Dialog";

function Page() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>Look</button>
      {open && (
        <Dialog title="A picture" onClose={() => setOpen(false)}>
          <p>What it shows</p>
        </Dialog>
      )}
    </>
  );
}

// In strict mode, React runs every effect twice.
test("a dialog closes with its button and with a click next to it", () => {
  render(<Page />, { wrapper: StrictMode });
  const look = () => fireEvent.click(screen.getByRole("button", { name: "Look" }));
  look();
  const dialog = screen.getByRole("dialog", { name: "A picture" });
  fireEvent.click(screen.getByText("What it shows"));
  expect(dialog.isConnected).toBe(true);
  fireEvent.click(dialog);
  expect(screen.queryByRole("dialog")).toBeNull();

  look();
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("dialog")).toBeNull();
});
