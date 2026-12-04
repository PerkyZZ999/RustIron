// W746 (QA-15): TanStack Router starts a view transition for each navigation
// and keeps only its `updateCallbackDone` promise. When a newer navigation
// skips a transition, the browser rejects its `ready` and `finished` promises
// with an AbortError that nothing handled, so it reached the console as an
// unhandled rejection. A skipped transition is expected, not an error.

type TransitionLike = { ready: Promise<unknown>; finished: Promise<unknown> };
type MorphStyle = { textContent: string | null; remove: () => void };
type ViewTransitionDocument = {
  startViewTransition?: (...args: never[]) => TransitionLike;
  createElement?: (tag: "style") => MorphStyle;
  head?: { append: (node: never) => void } | null;
};

/** W985: the lists whose row name morphs into the detail page heading. */
const MORPH_LISTS = ["/sites", "/apps", "/domains", "/operations"];

/**
 * W985: the detail path shared by a list row and its detail heading when a
 * route change goes from one of the lists to one of its records, or back.
 */
export function morphPath(from: string | undefined, to: string): string | null {
  const [list, detail] = from !== undefined && from.length < to.length ? [from, to] : [to, from];
  if (detail === undefined || !MORPH_LISTS.includes(list)) return null;
  const rest = detail.slice(list.length);
  if (!/^\/[^/]+$/.test(rest) || rest === "/new") return null;
  try {
    return decodeURIComponent(detail);
  } catch {
    return null;
  }
}

let pendingMorph: string | null = null;

/** W985: routeTransitionTypes records the path for the next typed transition. */
export function setPendingMorph(path: string | null): void {
  pendingMorph = path;
}

/** W985: the rule that names the row and the heading carrying `path`. */
export function morphRule(path: string): string {
  const value = path.replace(/["\\\n]/g, (char) => `\\${char === "\n" ? "a " : char}`);
  return `[data-morph="${value}"]{view-transition-name:detail-title}`;
}

/**
 * Wraps `startViewTransition` once so a skipped transition's promises are
 * handled. For W985 it also names the morphing row and heading with a rule
 * that lasts for the transition, so the heading is named whenever React
 * commits it, even after the router's update callback has settled.
 */
export function settleSkippedTransitions(doc: ViewTransitionDocument): void {
  const start = doc.startViewTransition;
  if (typeof start !== "function") return;
  doc.startViewTransition = ((arg?: { types?: string[] }) => {
    const typed = typeof arg === "object" && arg.types?.some((type) => type.startsWith("nav-"));
    const path = typed ? pendingMorph : null;
    pendingMorph = null;
    const style = path !== null ? doc.createElement?.("style") : undefined;
    if (style && path !== null && doc.head) {
      style.textContent = morphRule(path);
      doc.head.append(style as never);
    }
    const transition = (start as (arg?: unknown) => TransitionLike).call(doc, arg);
    transition.ready.catch(() => {});
    transition.finished.catch(() => {});
    if (style) transition.finished.finally(() => style.remove()).catch(() => {});
    return transition;
  }) as typeof start;
}

/** The Console's reduced-motion setting or the system's. */
export function reducedMotion(): boolean {
  return (
    document.documentElement.dataset.motion === "reduce" ||
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true
  );
}

/** W986: lists longer than this change without motion; capturing every row costs too much. */
export const GLIDE_MAX_ROWS = 50;

/**
 * W986: runs a filter or sort change so the visible rows glide to their new
 * places. `update` must change the DOM synchronously (React's `flushSync`).
 * Rows are named only for this transition (`html[data-glide]` in styles.css).
 */
export function glide(update: () => void): void {
  const root = document.documentElement;
  const rows = document.querySelectorAll("[data-glide] > li").length;
  if (
    typeof document.startViewTransition !== "function" ||
    rows === 0 ||
    rows > GLIDE_MAX_ROWS ||
    reducedMotion()
  ) {
    update();
    return;
  }
  root.dataset.glide = "";
  const transition = document.startViewTransition(update);
  transition.finished.finally(() => delete root.dataset.glide).catch(() => {});
}
