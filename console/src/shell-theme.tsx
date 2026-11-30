// W890 (item 129): split from shell.tsx. The theme preference.
import { createContext, useCallback, use, useEffect, useState } from "react";
import { useData } from "./data";
import { ageText } from "./page-parts";
import { type Mode } from "./shell-nav";

const darkQuery = "(prefers-color-scheme: dark)";

export type ThemePreference = "system" | Mode;

export function SourceBadge() {
  const { source } = useData();
  if (source.kind === "loading") {
    return (
      <span className="fixture" role="status">
        Loading observation…
      </span>
    );
  }
  if (source.kind === "unavailable") {
    return (
      <span className="fixture" role="status">
        {source.notEnrolled ? "Live · executor not enrolled" : "Live data unavailable"}
      </span>
    );
  }
  if (source.kind === "live") {
    return (
      <span className="fixture" role="status">
        Live · {source.host.host_id} · {source.stale ? "stale" : ageText(source.observedAt)}
      </span>
    );
  }
  return <span className="fixture">Fixture data · not live</span>;
}

function initialPreference(): ThemePreference {
  try {
    const stored = localStorage.getItem("ri-theme");
    if (stored === "dark" || stored === "light") return stored;
  } catch {
    // Storage can be unavailable; the system preference is the fallback.
  }
  return "system";
}

function systemMode(): Mode {
  try {
    return window.matchMedia(darkQuery).matches ? "dark" : "light";
  } catch {
    return "dark";
  }
}

export const ThemeContext = createContext<{
  preference: ThemePreference;
  mode: Mode;
  setPreference: (next: ThemePreference) => void;
}>({ preference: "system", mode: "dark", setPreference: () => {} });

/** Theme preference shared by the top bar toggle and the settings page. */
export function useThemePreference() {
  return use(ThemeContext);
}

export function useThemeState() {
  const [preference, setPreferenceState] = useState(initialPreference);
  const [system, setSystem] = useState(systemMode);
  const mode: Mode = preference === "system" ? system : preference;

  useEffect(() => {
    document.documentElement.dataset.theme = mode;
    document.documentElement.style.colorScheme = mode;
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", mode);
  }, [mode]);

  useEffect(() => {
    let media: MediaQueryList;
    try {
      media = window.matchMedia(darkQuery);
    } catch {
      return undefined;
    }
    const onChange = () => setSystem(media.matches ? "dark" : "light");
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const setPreference = useCallback((next: ThemePreference) => {
    setPreferenceState(next);
    try {
      if (next === "system") localStorage.removeItem("ri-theme");
      else localStorage.setItem("ri-theme", next);
    } catch {
      // The choice still applies for this visit without storage.
    }
  }, []);

  return { preference, mode, setPreference };
}
