import { expect, it } from "vitest";
import { normalizeVersion } from "../src/eol.js";

it("recognize spaced Python compatible release specifiers", () => {
  expect(normalizeVersion("~= 3.11.2")).toEqual({ normalized: "3.11.2", rangeNormalized: true });
  expect(normalizeVersion("~=3.11")).toEqual({ normalized: "3.11", rangeNormalized: true });
  expect(normalizeVersion("~1.2")).toEqual({ normalized: "1.2", rangeNormalized: true });
});
