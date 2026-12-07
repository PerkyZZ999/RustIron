// W1005 (item 180): a form error goes away when the browser refuses a field, so
// a stale message never sits beside the browser's own validation bubble.
import { afterEach, expect, test } from "bun:test";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { routeTree } from "./router";

afterEach(cleanup);

test("the setup form clears its error when the browser refuses a field", async () => {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/users"] }),
  });
  render(<RouterProvider router={router} />);
  await screen.findByRole("heading", { level: 1, name: "Users & access" });
  const pass = screen.getByLabelText("Password (min 10 characters)");
  const confirm = screen.getByLabelText("Confirm password");
  fireEvent.change(pass, { target: { value: "long-enough-1" } });
  fireEvent.change(confirm, { target: { value: "long-enough-2" } });
  fireEvent.submit(pass);
  expect(await screen.findByText("Passwords do not match.")).toBeTruthy();
  fireEvent.change(confirm, { target: { value: "short" } });
  // A real browser fires `invalid` instead of `submit` for a field under minLength.
  fireEvent.invalid(confirm);
  expect(screen.queryByText("Passwords do not match.")).toBeNull();
});
