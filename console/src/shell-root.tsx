// W890 (item 129): split from shell.tsx. The authenticated shell.
import { useRouterState } from "@tanstack/react-router";
import { type ReactNode, useEffect, useId, useMemo, useRef, useState } from "react";
import { ToastProvider } from "@/components/ui/toast";
import { initConsoleLog, logPageView } from "@/lib/log";
import { AuthProvider, useAuth } from "./auth-context";
import { DataProvider } from "./data";
import { PlanDraftProvider } from "./plan-workflow";
import { PreferencesProvider } from "./prefs";
import { type Mode, breadcrumbFor } from "./shell-nav";
import { ThemeContext, type ThemePreference, useThemeState } from "./shell-theme";
import { ConsoleSidebar, authGateScreen } from "./shell-sidebar";
import { ConsoleTopbar, SearchPalette, ThemeToggle } from "./shell-topbar";

function AuthenticatedShell({
  path,
  mode,
  setPreference,
  children,
}: {
  path: string;
  mode: Mode;
  setPreference: (next: ThemePreference) => void;
  children: ReactNode;
}) {
  const { status, resolved } = useAuth();
  const [navOpen, setNavOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [query, setQuery] = useState("");
  const searchId = useId();
  const menuRef = useRef<HTMLButtonElement>(null);

  const gate = authGateScreen(
    status,
    resolved,
    <ThemeToggle mode={mode} onChoose={setPreference} />,
  );
  const gated = gate !== null;

  useEffect(() => {
    if (gated) return;
    function onKey(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setQuery("");
        setSearchOpen(true);
      }
      if (event.key === "Escape") setNavOpen(false);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [gated]);

  function closeNav() {
    setNavOpen(false);
    menuRef.current?.focus();
  }

  if (gate) return gate;

  const sessionKey = status?.session?.sessionId ?? "open";

  return (
    <DataProvider key={sessionKey}>
      <PlanDraftProvider>
        <div className={navOpen ? "app nav-open" : "app"}>
          <a className="skip-link" href="#main">
            Skip to content
          </a>
          <ConsoleSidebar
            path={path}
            navOpen={navOpen}
            onNavigate={() => setNavOpen(false)}
            onClose={closeNav}
          />
          <button type="button" className="scrim" aria-label="Close menu" onClick={closeNav} />
          <div className="main-col">
            <ConsoleTopbar
              path={path}
              navOpen={navOpen}
              mode={mode}
              menuRef={menuRef}
              onOpenNav={() => setNavOpen(true)}
              onOpenSearch={() => setSearchOpen(true)}
              onChooseTheme={setPreference}
            />
            <main id="main">{children}</main>
          </div>
          <SearchPalette
            open={searchOpen}
            onOpenChange={setSearchOpen}
            query={query}
            setQuery={setQuery}
            searchId={searchId}
          />
        </div>
      </PlanDraftProvider>
    </DataProvider>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const path = useRouterState({ select: (state) => state.location.pathname });
  const { preference, mode, setPreference } = useThemeState();
  const themeValue = useMemo(
    () => ({ preference, mode, setPreference }),
    [preference, mode, setPreference],
  );

  useEffect(() => {
    initConsoleLog();
  }, []);

  useEffect(() => {
    const pathCrumbs = breadcrumbFor(path);
    logPageView(path, pathCrumbs[pathCrumbs.length - 1]?.label ?? "Host overview");
  }, [path]);

  return (
    <ThemeContext.Provider value={themeValue}>
      <PreferencesProvider>
        <ToastProvider>
          <AuthProvider>
            <AuthenticatedShell path={path} mode={mode} setPreference={setPreference}>
              {children}
            </AuthenticatedShell>
          </AuthProvider>
        </ToastProvider>
      </PreferencesProvider>
    </ThemeContext.Provider>
  );
}
