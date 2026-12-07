// Item 181: a signed-in user changes their own password; the server ends their other sessions.
import { afterEach, expect, test } from "bun:test";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";

import { routeTree } from "./router";

const realFetch = globalThis.fetch;
afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

function serve(changeReply: Response) {
  const sent: unknown[] = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url.includes("/api/accounts/status")) {
      return Response.json({
        auth_provider: "better-auth",
        setup_required: false,
        auth_required: true,
        user_count: 2,
        session: {
          sessionId: "s1",
          user: {
            id: "u2",
            name: "Viewer",
            email: "viewer@example.test",
            role: "viewer",
            twoFactorEnabled: false,
          },
        },
      });
    }
    if (url.includes("/api/auth/change-password")) {
      sent.push(JSON.parse(String(init?.body)));
      return changeReply;
    }
    return Response.json({}, { status: 404 });
  }) as unknown as typeof fetch;
  return sent;
}

async function fill(current: string, next: string, again: string) {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/users"] }),
  });
  render(<RouterProvider router={router} />);
  fireEvent.change(await screen.findByLabelText("Your current password"), {
    target: { value: current },
  });
  fireEvent.change(screen.getByLabelText("New password"), { target: { value: next } });
  fireEvent.change(screen.getByLabelText("New password again"), { target: { value: again } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
}

test("changes the password and says the other sessions are signed out", async () => {
  const sent = serve(Response.json({ token: "t", user: { email: "viewer@example.test" } }));
  await fill("OldPassword123!", "NewPassword456!", "NewPassword456!");
  expect(
    await screen.findByText("Password changed. Your other sessions are signed out."),
  ).toBeTruthy();
  expect(sent).toEqual([{ currentPassword: "OldPassword123!", newPassword: "NewPassword456!" }]);
  expect((screen.getByLabelText("Your current password") as HTMLInputElement).value).toBe("");
});

test("stops on different new passwords and names a wrong current password", async () => {
  const sent = serve(
    Response.json({ code: "INVALID_PASSWORD", message: "Invalid password" }, { status: 400 }),
  );
  await fill("OldPassword123!", "NewPassword456!", "NewPassword789!");
  expect(await screen.findByText("The new passwords do not match.")).toBeTruthy();
  expect(sent).toEqual([]);
  fireEvent.change(screen.getByLabelText("New password again"), {
    target: { value: "NewPassword456!" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(await screen.findByText("Your current password is not right.")).toBeTruthy();
});
