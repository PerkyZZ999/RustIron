// Shared reduced-motion store and usage-tone classifier with zero heavy library imports.
import { useSyncExternalStore } from "react";

function subscribeMotionPreference(onChange: () => void): () => void {
  const observer = new MutationObserver(onChange);
  observer.observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-motion"],
  });
  return () => observer.disconnect();
}

function subscribeSystemMotion(onChange: () => void): () => void {
  const query = window.matchMedia("(prefers-reduced-motion: reduce)");
  query.addEventListener("change", onChange);
  return () => query.removeEventListener("change", onChange);
}

/**
 * True when either the system or the Console asks for reduced motion. Plain
 * `matchMedia`, so shared page parts do not pull `motion` or `@number-flow`
 * into the first load.
 */
export function useCalmMotion(): boolean {
  const system = useSyncExternalStore(
    subscribeSystemMotion,
    () => window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    () => false,
  );
  const preferCalm = useSyncExternalStore(
    subscribeMotionPreference,
    () => document.documentElement.dataset.motion === "reduce",
    () => false,
  );
  return system || preferCalm;
}

export type MeterTone = "ok" | "warn" | "err" | "info";

/** The tone of a usage meter: calm below 70 %, warning to 90 %, then error. */
export function usageTone(percent: number): Exclude<MeterTone, "info"> {
  if (percent >= 90) return "err";
  if (percent >= 70) return "warn";
  return "ok";
}
