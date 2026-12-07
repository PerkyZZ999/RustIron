// Item 181: the Console's commands run as shown, with what the Console knows filled in.
import { afterEach, expect, test } from "bun:test";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";

import { routeTree } from "./router";

afterEach(cleanup);

async function pageText(path: string, ready: RegExp): Promise<string> {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  render(<RouterProvider router={router} />);
  await screen.findAllByText(ready);
  return document.body.textContent ?? "";
}

test("the Maintenance page's password rotation command uses the CLI's flags", async () => {
  const text = await pageText("/sites/site_8KD2QW/maintenance", /Database password rotation/);
  expect(text).toContain("rustiron plan create site-credential-rotate --plan-id");
  expect(text).toContain("--site-id 'site_8KD2QW'");
  expect(text).not.toMatch(/site-credential-rotate --site /);
});

test("the plan review sets the plan window and ID for the operator", async () => {
  const text = await pageText("/plans/new/review", /Check it, then sign on your computer/);
  expect(text).toContain("NOW=$(date +%s)");
  expect(text).toContain('--valid-from "$NOW" --expires-at "$((NOW + 3600))"');
  expect(text).toContain('--plan-id "plan_${NOW}_1"');
});
