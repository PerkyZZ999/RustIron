// W1004 (item 180): a session that ends while the Console is open sends the
// operator back to sign-in on the next request that the server refuses.
import { afterEach, expect, test } from "bun:test";
import { act, cleanup, render, screen } from "@testing-library/react";
import { AuthProvider, useAuth } from "./auth-context";
import { consoleRequest } from "./console-request";

afterEach(cleanup);

function Who() {
  const { status } = useAuth();
  return <p>{status ? (status.session ? "signed in" : "signed out") : "unknown"}</p>;
}

test("an AUTH_REQUIRED reply refreshes the sign-in state", async () => {
  const original = globalThis.fetch;
  let signedIn = true;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.endsWith("/api/accounts/status")) {
      return Response.json({
        auth_provider: "better-auth",
        auth_required: true,
        setup_required: false,
        user_count: 1,
        session: signedIn ? { sessionId: "s", user: { id: "u", role: "admin" } } : null,
      });
    }
    return Response.json({ error: "AUTH_REQUIRED" }, { status: 401 });
  }) as typeof fetch;
  try {
    render(
      <AuthProvider>
        <Who />
      </AuthProvider>,
    );
    expect(await screen.findByText("signed in")).toBeTruthy();
    signedIn = false;
    await act(async () => {
      await consoleRequest("/api/observation");
    });
    expect(await screen.findByText("signed out")).toBeTruthy();
  } finally {
    globalThis.fetch = original;
  }
});
