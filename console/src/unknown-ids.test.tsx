// W1003 (item 180): a detail page for an unknown ID says so; it never shows
// another record's page under the requested address.
import { afterEach, expect, test } from "bun:test";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { routeTree } from "./router";

afterEach(cleanup);

async function open(path: string) {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => Response.json({ source: "fixture" })) as unknown as typeof fetch;
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  render(<RouterProvider router={router} />);
  const heading = await screen.findByRole("heading", { level: 1 });
  globalThis.fetch = original;
  return heading.textContent ?? "";
}

test("an unknown site's Maintenance tab does not show the first site", async () => {
  expect(await open("/sites/site_NOPE/maintenance")).toBe("Not in this fixture");
  expect(screen.queryByText("shop.lab.test")).toBeNull();
});

test("an unknown app does not show the first sample app", async () => {
  expect(await open("/apps/nope")).toBe("nope");
  expect(screen.getByText("App not found on this host")).toBeTruthy();
});

test("an unknown EmDash migration does not show the sample rehearsal", async () => {
  await open("/migration/emdash/nope");
  expect(screen.getByText(/Rehearsal nope is not recorded/)).toBeTruthy();
  expect(screen.queryByText(/Verified/)).toBeNull();
});
