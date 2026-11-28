/**
 * The Console's router link. TanStack Router marks a link `aria-current="page"`
 * when the address is the link's address or anything under it, so an Overview
 * tab, a breadcrumb, or a "back to the list" link was announced (and styled) as
 * the current page on every sub-page (owner report, 2026-11-28). Here a link is
 * current only for its exact address and search; the sidebar sets its own
 * section highlight.
 */
import { Link as RouterLink, type LinkComponent } from "@tanstack/react-router";
import type { ReactElement } from "react";

const EXACT = { exact: true } as const;
// Callers are type-checked against LinkComponent<"a"> below; only this inner
// pass-through skips TanStack's per-route generics.
const Inner = RouterLink as unknown as (props: Record<string, unknown>) => ReactElement;

export const Link = ((props) => (
  <Inner {...props} activeOptions={{ ...EXACT, ...props.activeOptions }} />
)) as LinkComponent<"a">;
