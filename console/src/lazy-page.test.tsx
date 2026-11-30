// W861 (item 86): the lazy page reads its code with use() on every render.
import { afterEach, expect, it } from "bun:test";
import { act, cleanup, render, screen } from "@testing-library/react";
import { Suspense } from "react";

import { isMissingChunk, lazyPage } from "./lazy-page";

afterEach(cleanup);

it("suspends once, then renders the named export, and preload loads once", async () => {
  let loads = 0;
  const Page = lazyPage(async () => {
    loads += 1;
    return { Hello: ({ who }: { who?: string }) => <h1>Hello {who}</h1> };
  }, "Hello");
  await Page.preload();
  await Page.preload();
  expect(loads).toBe(1);
  const errors: unknown[] = [];
  const original = console.error;
  console.error = (...args: unknown[]) => errors.push(args.join(" "));
  try {
    await act(async () => {
      render(
        <Suspense fallback={<p>Loading</p>}>
          <Page {...{ who: "Admin" }} />
        </Suspense>,
      );
    });
  } finally {
    console.error = original;
  }
  expect(screen.getByRole("heading").textContent).toBe("Hello Admin");
  expect(errors.filter((e) => String(e).includes("use()"))).toEqual([]);
});

it("forgets a failed load so the next render tries again", async () => {
  let fail = true;
  const Page = lazyPage(async () => {
    if (fail) throw new Error("network down");
    return { Ok: () => <p>ok</p> };
  }, "Ok");
  await expect(Page.preload()).rejects.toThrow("network down");
  fail = false;
  await Page.preload();
});

it("knows the browsers' missing-chunk texts and nothing else", () => {
  expect(isMissingChunk(new Error("Failed to fetch dynamically imported module: /a.js"))).toBe(
    true,
  );
  expect(isMissingChunk(new Error("Importing a module script failed."))).toBe(true);
  expect(isMissingChunk(new Error("network down"))).toBe(false);
  expect(isMissingChunk(null)).toBe(false);
});
