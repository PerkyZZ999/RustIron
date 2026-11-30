// W861 (item 86): a lazily loaded route page that always reads its code with `use()`.
// TanStack's `lazyRouteComponent` calls `use()` only while the code is missing, so a
// render that suspended once and then finished without it made React warn about a
// conditional `use()` (seen on a slow CI runner). This keeps what the router relies
// on: `.preload()` before a navigation, and one page reload when a deployed update
// removed the chunk an open tab still names.
import { type ComponentType, createElement, type ReactElement, use } from "react";

type Tracked<T> = Promise<T> & { status?: "fulfilled"; value?: T };
type PropsOf<C> = C extends ComponentType<infer P> ? P : never;

/** The browsers' texts for a dynamic import whose file no longer exists. */
export function isMissingChunk(error: unknown): boolean {
  const message = (error as { message?: unknown } | null)?.message;
  return (
    typeof message === "string" &&
    (message.startsWith("Failed to fetch dynamically imported module") ||
      message.startsWith("error loading dynamically imported module") ||
      message.startsWith("Importing a module script failed"))
  );
}

function reloadOnceFor(error: unknown): void {
  if (
    !isMissingChunk(error) ||
    typeof window === "undefined" ||
    typeof sessionStorage === "undefined"
  )
    return;
  const key = `rustiron_chunk_reload:${(error as Error).message}`;
  if (sessionStorage.getItem(key)) return;
  sessionStorage.setItem(key, "1");
  window.location.reload();
}

export function lazyPage<M, K extends keyof M>(
  load: () => Promise<M>,
  name: K,
): ((props: PropsOf<M[K]>) => ReactElement) & { preload: () => Promise<void> } {
  let promise: Tracked<ComponentType<object>> | undefined;
  const code = (): Tracked<ComponentType<object>> => {
    if (!promise) {
      const loading: Tracked<ComponentType<object>> = load().then(
        (module) => {
          const page = module[name] as ComponentType<object>;
          // React reads a fulfilled promise without suspending (React 19 thenable status).
          loading.status = "fulfilled";
          loading.value = page;
          return page;
        },
        (error: unknown) => {
          promise = undefined;
          reloadOnceFor(error);
          throw error;
        },
      );
      promise = loading;
    }
    return promise;
  };
  function LazyPage(props: PropsOf<M[K]>) {
    return createElement(use(code() as Promise<ComponentType<object>>), props as object);
  }
  LazyPage.preload = () => code().then(() => undefined);
  return LazyPage;
}
