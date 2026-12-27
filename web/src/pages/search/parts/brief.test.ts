import { expect, test } from "vitest";
import { columnsOf, whatItIs } from "./brief";

const about = (type: string, maker: string, makerProbable = false) => ({ type, maker, makerProbable, person: "" });

test("a kind and who made it, and no kind that says less than its maker", () => {
  expect([about("phone", "Meridian"), about("general purpose", "Northgate", true), about("phone", ""), about("", "Northgate", true)].map(whatItIs)).toEqual(["Mobile phone, Meridian", "Computer, probably Northgate", "Mobile phone", "Probably Northgate"]);
  expect([about("specialized", "Corvid"), about("specialized", "Corvid", true), about("specialized", "")].map(whatItIs)).toEqual(["Corvid", "Probably Corvid", "Single-purpose device"]);
  expect(whatItIs()).toBe("");
  expect(columnsOf([{}, { about: about("", "") }])).toEqual({ what: false, person: false });
});
