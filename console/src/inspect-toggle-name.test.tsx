// W1007 (item 180): the Inspect toggle's name contains its visible text
// (WCAG 2.5.3), so "Close" can be spoken or found by name when the panel is open.
import { afterEach, expect, test } from "bun:test";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { routeTree } from "./router";

afterEach(cleanup);

for (const [path, heading, host] of [
  ["/sites", "Websites", "shop.lab.test"],
  ["/apps", "Apps", "emdash.lab.test"],
  ["/domains", "Domains", "blog.lab.test"],
] as const) {
  test(`${heading}: the open toggle is named Close ${host}`, async () => {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: [path] }),
    });
    render(<RouterProvider router={router} />);
    await screen.findByRole("heading", { level: 1, name: heading });
    const toggle = screen.getByRole("button", { name: `Inspect ${host}` });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    const close = screen.getByRole("button", { name: `Close ${host}` });
    expect(close.textContent).toBe("Close");
    expect(close.getAttribute("aria-expanded")).toBe("true");
  });
}
