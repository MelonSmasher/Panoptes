import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { expect, test } from "vitest";
import { QueryLink } from "./QueryLink";

test("a query leads to what it finds, and none leads nowhere", () => {
  render(
    <MemoryRouter>
      <QueryLink query="port:22" label="3 devices on port 22">3 devices</QueryLink>
      <QueryLink query="">4 devices</QueryLink>
      <QueryLink query=" " className="x">5 devices</QueryLink>
    </MemoryRouter>,
  );
  expect(screen.getAllByRole("link").map((a) => [a.getAttribute("href"), a.getAttribute("aria-label")])).toEqual([["/?q=port%3A22", "3 devices on port 22"]]);
  expect(screen.getByText(/4 devices/)).toBeTruthy();
  expect(screen.getByText("5 devices").className).toBe("x");
});
