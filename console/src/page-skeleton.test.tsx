// Item 97: a lazily loaded page shows the page frame while its code arrives.
import { afterEach, expect, it } from "bun:test";
import { cleanup, render, screen } from "@testing-library/react";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router";

import { lazyPage } from "./lazy-page";
import { pendingPage } from "./router";

afterEach(cleanup);

it("shows the loading frame until a slow page's code arrives, then the page", async () => {
  const rootRoute = createRootRoute();
  const slow = createRoute({
    getParentRoute: () => rootRoute,
    path: "/",
    component: lazyPage(
      () =>
        new Promise<{ default: () => React.JSX.Element }>((resolve) =>
          setTimeout(() => resolve({ default: () => <h1>Loaded page</h1> }), 500),
        ),
      "default",
    ),
  });
  const router = createRouter({
    routeTree: rootRoute.addChildren([slow]),
    history: createMemoryHistory({ initialEntries: ["/"] }),
    ...pendingPage,
  });
  render(<RouterProvider router={router} />);
  expect((await screen.findByRole("status")).textContent).toBe("Loading the page");
  expect(
    await screen.findByRole("heading", { name: "Loaded page" }, { timeout: 2000 }),
  ).toBeTruthy();
  expect(screen.queryByRole("status")).toBeNull();
});
