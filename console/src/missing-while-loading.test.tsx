// W1008 (item 180): while data is on its way, or after it failed, a page says so;
// it does not claim a record is missing or count zero mailboxes.
import { afterEach, expect, test } from "bun:test";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { routeTree } from "./router";

afterEach(cleanup);

test("a site page waits for the observation before saying not found", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (() => new Promise<Response>(() => {})) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/sites/site_8KD2QW"] }),
    });
    render(<RouterProvider router={router} />);
    expect(await screen.findByText("Checking this server…")).toBeTruthy();
    expect(screen.queryByText(/^Not in this/)).toBeNull();
  } finally {
    globalThis.fetch = original;
  }
});

async function emailPage(reply: () => Promise<Response>) {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = String(input instanceof Request ? input.url : input);
    return url.includes("/api/mail") ? reply() : Response.json({ source: "fixture" });
  }) as typeof fetch;
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/mail"] }),
  });
  render(<RouterProvider router={router} />);
  await screen.findByRole("heading", { level: 1, name: "Email" });
  return () => {
    globalThis.fetch = original;
  };
}

test("Email does not count zero mailboxes before or without the catalog", async () => {
  let restore = await emailPage(() => new Promise<Response>(() => {}));
  try {
    expect(screen.getByText("Reading the mail catalog…")).toBeTruthy();
    expect(screen.queryByText(/^0 mailboxes/)).toBeNull();
  } finally {
    restore();
    cleanup();
  }
  restore = await emailPage(async () => Response.json({ error: "INTERNAL" }, { status: 500 }));
  try {
    expect(await screen.findByText("The mail catalog could not be read.")).toBeTruthy();
    expect(screen.queryByText(/^0 mailboxes/)).toBeNull();
  } finally {
    restore();
  }
});
