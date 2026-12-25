import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { renderSearch, resultsFor } from "../testing";

const names = () => [...document.querySelectorAll(".found__do > :not(.found__filters)")].map((one) => one.textContent!.replace(/ the results$/, "").trim());

test("what can be done with the results is in the same order, whether the search is saved or not", async () => {
  renderSearch(resultsFor("status:stale"));
  await screen.findByText(/^Saved as/);
  expect(names().slice(1, 4)).toEqual(["Alert me", "Download", "Break it down"]);
});

test("a search that finds nothing says once that it left older devices out", async () => {
  renderSearch(resultsFor("vendor:nobody"));
  await screen.findByRole("heading", { name: "No device matches" });
  expect(screen.queryByText(/Include older devices/)).toBeNull();
  expect(screen.getByRole("link", { name: "Search older devices too" })).toBeTruthy();
});
