// Item 181 follow-up: leaving a form with unsaved input asks first.
import { afterEach, expect, test } from "bun:test";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";

import { routeTree } from "./router";

afterEach(cleanup);

async function open(path: string) {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  render(<RouterProvider router={router} />);
  return router;
}

test("asks before leaving Add website with changed input, and stays or leaves", async () => {
  const router = await open("/sites/new");
  fireEvent.change(await screen.findByLabelText("Domain name"), {
    target: { value: "shop.example.org" },
  });
  fireEvent.click(screen.getByRole("link", { name: /All sites/ }));
  expect(await screen.findByRole("alertdialog", { name: "Leave this page?" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Stay on this page" }));
  await act(() => Bun.sleep(50));
  expect(router.state.location.pathname).toBe("/sites/new");
  expect((screen.getByLabelText("Domain name") as HTMLInputElement).value).toBe("shop.example.org");
  fireEvent.click(screen.getByRole("link", { name: /All sites/ }));
  fireEvent.click(await screen.findByRole("button", { name: "Leave and lose changes" }));
  await act(() => Bun.sleep(50));
  expect(router.state.location.pathname).toBe("/sites");
});

test("leaves Add website at once when nothing changed", async () => {
  const router = await open("/sites/new");
  await screen.findByLabelText("Domain name");
  fireEvent.click(screen.getByRole("link", { name: /All sites/ }));
  await act(() => Bun.sleep(50));
  expect(router.state.location.pathname).toBe("/sites");
  expect(screen.queryByRole("alertdialog")).toBeNull();
});

test("asks before leaving Add domain with changed input", async () => {
  await open("/domains/new");
  const zone = await screen.findByLabelText(/^Domain/);
  fireEvent.change(zone, { target: { value: "other.example.org" } });
  fireEvent.click(screen.getAllByRole("link", { name: "Domains" }).at(0) as HTMLElement);
  expect(await screen.findByRole("alertdialog", { name: "Leave this page?" })).toBeTruthy();
});

test("asks before leaving Submit a signed plan with a file added", async () => {
  await open("/plans/submit");
  const input = (await screen.findByLabelText(/Choose file plan\.json$/)) as HTMLInputElement;
  fireEvent.change(input, { target: { files: [new File(["{}"], "plan.json")] } });
  await screen.findByText(/Added: plan\.json /);
  fireEvent.click(screen.getAllByRole("link", { name: "Operations" }).at(0) as HTMLElement);
  expect(await screen.findByRole("alertdialog", { name: "Leave this page?" })).toBeTruthy();
});
