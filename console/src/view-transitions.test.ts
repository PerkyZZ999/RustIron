// W746 (QA-15): a skipped view transition never becomes an unhandled rejection.
// W985: the list row name morphs into the detail heading. W986: list glide.
import { afterEach, describe, expect, mock, test } from "bun:test";

import {
  GLIDE_MAX_ROWS,
  glide,
  morphPath,
  morphRule,
  setPendingMorph,
  settleSkippedTransitions,
} from "./view-transitions";

test("the wrapper handles a transition's ready and finished promises", () => {
  const ready = { catch: mock(() => undefined) };
  const finished = { catch: mock(() => undefined) };
  const transition = { ready, finished, updateCallbackDone: Promise.resolve() };
  const start = mock(() => transition);
  const doc = { startViewTransition: start } as unknown as {
    startViewTransition?: () => typeof transition;
  };
  settleSkippedTransitions(doc as never);
  const returned = doc.startViewTransition?.();
  expect(returned).toBe(transition);
  expect(start).toHaveBeenCalledTimes(1);
  expect(ready.catch).toHaveBeenCalledTimes(1);
  expect(finished.catch).toHaveBeenCalledTimes(1);
});

test("a document without view transitions is left alone", () => {
  const doc: { startViewTransition?: () => never } = {};
  settleSkippedTransitions(doc);
  expect(doc.startViewTransition).toBeUndefined();
});

test("only a list and one of its records share a morph path", () => {
  expect(morphPath("/sites", "/sites/s_1")).toBe("/sites/s_1");
  expect(morphPath("/domains/a.lab.test", "/domains")).toBe("/domains/a.lab.test");
  expect(morphPath("/operations", "/operations/op%201")).toBe("/operations/op 1");
  expect(morphPath("/sites", "/sites/new")).toBeNull();
  expect(morphPath("/apps/a", "/apps/a/logs")).toBeNull();
  expect(morphPath("/apps", "/domains")).toBeNull();
  expect(morphPath("/plans", "/plans/p1")).toBeNull();
  expect(morphPath(undefined, "/sites/s_1")).toBeNull();
  expect(morphPath("/sites", "/sites/%E0%A4%A")).toBeNull();
});

test("the morph rule quotes the path", () => {
  expect(morphRule("/sites/s_1")).toBe(
    '[data-morph="/sites/s_1"]{view-transition-name:detail-title}',
  );
  expect(morphRule('/domains/a"b\\c')).toBe(
    '[data-morph="/domains/a\\"b\\\\c"]{view-transition-name:detail-title}',
  );
});

test("a typed transition adds the morph rule until it finishes", async () => {
  const added: { textContent: string | null; removed: boolean }[] = [];
  let finish = () => {};
  const finished = new Promise<void>((resolve) => (finish = resolve));
  const doc = {
    createElement: () => {
      const style = {
        textContent: null as string | null,
        removed: false,
        remove: () => (style.removed = true),
      };
      return style;
    },
    head: { append: (style: (typeof added)[number]) => added.push(style) },
    startViewTransition: (_arg: unknown) => ({ ready: Promise.resolve(), finished }),
  };
  settleSkippedTransitions(doc as never);
  const start = doc.startViewTransition as (arg: unknown) => unknown;
  setPendingMorph("/sites/s_1");
  start({ types: ["nav-forward"], update: () => {} });
  expect(added.map((style) => style.textContent)).toEqual([morphRule("/sites/s_1")]);
  // The pending path is used once; an untyped transition never morphs.
  setPendingMorph("/sites/s_2");
  start(() => {});
  start({ types: ["nav-back"] });
  expect(added).toHaveLength(1);
  finish();
  await finished;
  await Promise.resolve();
  expect(added[0]?.removed).toBe(true);
});

describe("W986: list glide", () => {
  const listOf = (count: number) => {
    document.body.innerHTML = `<ul data-glide>${"<li></li>".repeat(count)}</ul>`;
  };
  const withTransitions = () => {
    let finish = () => {};
    const finished = new Promise<void>((resolve) => (finish = resolve));
    const start = mock((update: () => void) => {
      update();
      return { finished };
    });
    Object.assign(document, { startViewTransition: start });
    return { start, finish, finished };
  };
  afterEach(() => {
    Reflect.deleteProperty(document, "startViewTransition");
    delete document.documentElement.dataset.motion;
    document.body.innerHTML = "";
  });

  test("a short list changes inside a transition with its rows named until it ends", async () => {
    listOf(GLIDE_MAX_ROWS);
    const { start, finish, finished } = withTransitions();
    const update = mock(() => expect(document.documentElement.dataset.glide).toBe(""));
    glide(update);
    expect(start).toHaveBeenCalledTimes(1);
    expect(update).toHaveBeenCalledTimes(1);
    finish();
    await finished;
    await Promise.resolve();
    expect(document.documentElement.dataset.glide).toBeUndefined();
  });

  test("long lists, empty pages, and reduced motion change without a transition", () => {
    const { start } = withTransitions();
    const update = mock(() => {});
    listOf(GLIDE_MAX_ROWS + 1);
    glide(update);
    listOf(0);
    glide(update);
    listOf(3);
    document.documentElement.dataset.motion = "reduce";
    glide(update);
    expect(update).toHaveBeenCalledTimes(3);
    expect(start).not.toHaveBeenCalled();
  });
});
