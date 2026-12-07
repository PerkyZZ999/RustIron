// W890 (item 129): split from shell.tsx. The top bar, search, and notifications.
import { useNavigate, useRouterState } from "@tanstack/react-router";
import { Link } from "@/components/console/link";
import {
  ArrowRight,
  Bell,
  ChevronRight,
  CircleAlert,
  Menu,
  Moon,
  RefreshCw,
  Search,
  Sun,
  X,
} from "lucide-react";
import { type RefObject, useId, useMemo, useState } from "react";
import { CommandDialog, CommandDialogPopup } from "@/components/ui/command-dialog";
import { Popover, PopoverPopup, PopoverTrigger } from "@/components/ui/popover";
import { toastManager } from "@/components/ui/toast";
import { logInteraction } from "@/lib/log";
import { cn } from "@/lib/utils";
import { useData } from "./data";
import { searchTargets } from "./fixture";
import { consoleSearchPages, liveAttention, liveSearchTargetsFromData } from "./live";
import { kbSearchTargets } from "./kb-index";
import { Glyph } from "./ui";
import { type Mode, breadcrumbFor } from "./shell-nav";
import { ObservationBadge } from "./shell-sidebar";

export function SearchPalette({
  open,
  onOpenChange,
  query,
  setQuery,
  searchId,
}: {
  open: boolean;
  onOpenChange: (next: boolean) => void;
  query: string;
  setQuery: (value: string) => void;
  searchId: string;
}) {
  const data = useData();
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const titleId = useId();
  const targets = useMemo(() => {
    if (!open) return [];
    const baseTargets =
      data.source.kind === "fixture"
        ? searchTargets
        : data.observation
          ? liveSearchTargetsFromData(
              data.sites,
              data.operations,
              data.recovery,
              data.siteSnapshots,
            )
          : consoleSearchPages;
    return [...baseTargets, ...kbSearchTargets()];
  }, [
    open,
    data.source.kind,
    data.observation,
    data.sites,
    data.operations,
    data.recovery,
    data.siteSnapshots,
  ]);
  const matches = useMemo(() => {
    if (!open) return [];
    const needle = query.trim().toLowerCase();
    return needle ? targets.filter((item) => item.label.toLowerCase().includes(needle)) : targets;
  }, [open, targets, query]);

  function openTarget(href: string) {
    onOpenChange(false);
    setQuery("");
    logInteraction("command_navigate", { href });
    void navigate({ to: href });
  }

  return (
    <CommandDialog
      open={open}
      onOpenChange={(next) => {
        onOpenChange(next);
        if (!next) setQuery("");
      }}
    >
      <CommandDialogPopup aria-labelledby={titleId}>
        <div className="flex items-center gap-2.5 border-b border-border px-4 py-3">
          <h2 id={titleId} className="sr-only">
            Search Console
          </h2>
          <Search aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
          <input
            id={searchId}
            aria-label="Search sites, operations, artifacts"
            placeholder="Jump to sites, apps, domains, operations…"
            value={query}
            autoComplete="off"
            spellCheck={false}
            className="w-full min-w-0 bg-transparent text-sm text-foreground outline-none placeholder:text-muted-foreground"
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && matches[0]) {
                event.preventDefault();
                openTarget(matches[0].href);
              }
            }}
          />
          <button
            type="button"
            aria-label="Close search"
            onClick={() => onOpenChange(false)}
            className="grid size-7 shrink-0 cursor-pointer place-items-center rounded-control text-muted-foreground transition-colors hover:bg-hover hover:text-foreground"
          >
            <X aria-hidden="true" className="size-4" />
          </button>
        </div>
        <ul className="max-h-80 overflow-y-auto scrollbar-thin p-2">
          {matches.length === 0 ? (
            <li className="px-3 py-8 text-center text-sm text-muted-foreground">
              No matches. Filters do not run host commands.
            </li>
          ) : (
            matches.map((item) => (
              <li key={item.href}>
                <button
                  type="button"
                  onClick={() => openTarget(item.href)}
                  className="flex w-full cursor-pointer items-center justify-between gap-3 rounded-control px-3 py-2 text-left text-sm text-foreground transition-colors hover:bg-selection"
                >
                  <span className="truncate">{item.label}</span>
                  {item.href === pathname ? (
                    <span className="rounded-full border border-border bg-subtle px-2 py-0.5 text-xs text-muted-foreground">
                      Current
                    </span>
                  ) : (
                    <ArrowRight
                      aria-hidden="true"
                      className="size-3.5 shrink-0 text-muted-foreground"
                    />
                  )}
                </button>
              </li>
            ))
          )}
        </ul>
        <div className="flex items-center justify-between border-t border-border bg-subtle px-4 py-2 text-xs text-muted-foreground">
          <span>↵ Open first match · Esc Close</span>
          <span>Read-only jump list</span>
        </div>
      </CommandDialogPopup>
    </CommandDialog>
  );
}

const fixtureAttention = {
  count: 1,
  items: [
    {
      href: "/operations/op_7Q2KX9",
      label: "Config activation op_7Q2KX9 · shop.lab.test",
    },
  ],
};

function NotificationsButton() {
  const data = useData();
  const [open, setOpen] = useState(false);
  const attention = useMemo(
    () =>
      data.source.kind === "fixture"
        ? fixtureAttention
        : data.observation
          ? liveAttention(data.observation)
          : { count: 0, items: [] },
    [data.source.kind, data.observation],
  );
  const { count, items } = attention;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        aria-label={count > 0 ? `Notifications, ${count} need attention` : "Notifications"}
        className="relative grid size-9 cursor-pointer place-items-center rounded-control border border-border bg-raised text-muted-foreground transition-colors duration-150 hover:border-border-strong hover:bg-hover hover:text-foreground active:scale-[0.98]"
      >
        <Bell aria-hidden="true" className="size-4" strokeWidth={1.75} />
        {count > 0 ? (
          <span
            aria-hidden="true"
            className="absolute -right-1.5 -top-1.5 grid h-4.5 min-w-4.5 place-items-center rounded-full border border-destructive bg-error-surface px-1 text-[11px] font-semibold leading-none text-destructive tabular"
          >
            {count}
          </span>
        ) : null}
      </PopoverTrigger>
      <PopoverPopup align="end" className="w-84 overflow-hidden p-0">
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <h2 className="text-sm font-semibold text-foreground">
            {count > 0 ? "Needs attention" : "Notifications"}
          </h2>
          {count > 0 ? (
            <span className="rounded-full border border-border bg-subtle px-2 py-0.5 text-xs font-medium text-muted-foreground tabular">
              {count} open
            </span>
          ) : null}
        </div>
        <ul className="max-h-72 divide-y divide-border overflow-y-auto scrollbar-thin">
          {items.length === 0 ? (
            <li className="px-4 py-8 text-center text-sm text-muted-foreground">
              No current incidents in this observation.
            </li>
          ) : (
            items.map((item) => (
              <li key={`${item.href}-${item.label}`}>
                <Link
                  to={item.href}
                  onClick={() => {
                    setOpen(false);
                    logInteraction("notification_open", { href: item.href });
                  }}
                  className="group flex w-full items-start gap-2.5 px-4 py-3 text-left text-sm text-foreground transition-colors hover:bg-hover hover:no-underline"
                >
                  <CircleAlert
                    aria-hidden="true"
                    className="mt-0.5 size-4 shrink-0 text-destructive"
                  />
                  <span className="min-w-0 flex-1 leading-5">{item.label}</span>
                  <ArrowRight
                    aria-hidden="true"
                    className="mt-1 size-3.5 shrink-0 text-muted-foreground transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-foreground"
                  />
                </Link>
              </li>
            ))
          )}
        </ul>
        <div className="border-t border-border bg-subtle px-4 py-2.5">
          <Link
            to="/host/diagnoses"
            onClick={() => setOpen(false)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-focus hover:underline"
          >
            View all host diagnoses
            <ArrowRight aria-hidden="true" className="size-3" />
          </Link>
        </div>
      </PopoverPopup>
    </Popover>
  );
}

function TopbarRefreshButton() {
  const { refresh, refreshing } = useData();

  return (
    <button
      className={cn(
        "grid size-9 cursor-pointer place-items-center rounded-control border border-border bg-raised text-muted-foreground transition-colors duration-150 hover:border-border-strong hover:bg-hover hover:text-foreground active:scale-[0.98]",
        refreshing && "text-foreground",
      )}
      type="button"
      aria-label="Refresh host data"
      title="Refresh host data"
      onClick={async () => {
        logInteraction("host_refresh");
        const fresh = await refresh();
        // W682: say so when the refresh did not reach the host instead of claiming success.
        toastManager.add(
          fresh
            ? { id: "host-refresh", type: "success", title: "Host data refreshed" }
            : { id: "host-refresh", type: "warning", title: "Host data unavailable" },
        );
      }}
    >
      <RefreshCw
        aria-hidden="true"
        className={cn("size-4", refreshing && "animate-spin motion-reduce:animate-none")}
      />
    </button>
  );
}

export function ThemeToggle({ mode, onChoose }: { mode: Mode; onChoose: (next: Mode) => void }) {
  return (
    <div
      className="inline-flex h-9 items-center rounded-control border border-border bg-subtle p-0.5"
      role="group"
      aria-label="Theme"
    >
      <button
        type="button"
        aria-pressed={mode === "light"}
        aria-label="Light theme"
        onClick={() => onChoose("light")}
        className={cn(
          "grid size-7.5 cursor-pointer place-items-center rounded-[6px] transition-colors",
          mode === "light"
            ? "bg-raised text-foreground shadow-xs"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Sun aria-hidden="true" className="size-4" strokeWidth={1.75} />
      </button>
      <button
        type="button"
        aria-pressed={mode === "dark"}
        aria-label="Dark theme"
        onClick={() => onChoose("dark")}
        className={cn(
          "grid size-7.5 cursor-pointer place-items-center rounded-[6px] transition-colors",
          mode === "dark"
            ? "bg-raised text-foreground shadow-xs"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Moon aria-hidden="true" className="size-4" strokeWidth={1.75} />
      </button>
    </div>
  );
}

export function ConsoleTopbar({
  path,
  navOpen,
  mode,
  menuRef,
  onOpenNav,
  onOpenSearch,
  onChooseTheme,
}: {
  path: string;
  navOpen: boolean;
  mode: Mode;
  menuRef: RefObject<HTMLButtonElement | null>;
  onOpenNav: () => void;
  onOpenSearch: () => void;
  onChooseTheme: (next: Mode) => void;
}) {
  const crumbs = breadcrumbFor(path);
  return (
    <header className="topbar glass-shell">
      <div className="flex min-w-0 items-center gap-3">
        <button
          ref={menuRef}
          className="icon-btn menu-btn"
          type="button"
          aria-label="Menu"
          aria-controls="sidebar"
          aria-expanded={navOpen}
          onClick={onOpenNav}
        >
          <Glyph icon={Menu} />
        </button>
        <nav
          aria-label="Breadcrumb"
          className="hidden min-w-0 items-center gap-1.5 text-sm md:flex"
        >
          {crumbs.map((crumb, index) => (
            <span key={`${crumb.label}-${index}`} className="flex min-w-0 items-center gap-1.5">
              {index > 0 ? (
                <ChevronRight
                  aria-hidden="true"
                  className="size-3.5 shrink-0 text-muted-foreground"
                  strokeWidth={2}
                />
              ) : null}
              {crumb.href ? (
                <Link
                  to={crumb.href}
                  className="truncate text-muted-foreground transition-colors hover:text-foreground hover:no-underline"
                >
                  {crumb.label}
                </Link>
              ) : (
                <span aria-current="page" className="truncate font-medium text-foreground">
                  {crumb.label}
                </span>
              )}
            </span>
          ))}
        </nav>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <button
          className="hidden h-9 w-52 cursor-pointer items-center gap-2 rounded-control border border-border bg-subtle px-3 text-sm text-muted-foreground transition-colors duration-150 hover:border-border-strong hover:bg-hover hover:text-foreground sm:flex lg:w-64"
          type="button"
          onClick={onOpenSearch}
        >
          <Search aria-hidden="true" className="size-4 shrink-0" strokeWidth={1.75} />
          <span className="flex-1 truncate text-left">Search Console…</span>
          <kbd className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[11px] leading-none text-muted-foreground">
            Ctrl K
          </kbd>
        </button>
        <button
          type="button"
          aria-label="Open search"
          onClick={onOpenSearch}
          className="grid size-9 cursor-pointer place-items-center rounded-control border border-border bg-raised text-muted-foreground transition-colors hover:border-border-strong hover:bg-hover hover:text-foreground sm:hidden"
        >
          <Search aria-hidden="true" className="size-4" strokeWidth={2} />
        </button>
        <ThemeToggle mode={mode} onChoose={onChooseTheme} />
        <TopbarRefreshButton />
        <NotificationsButton />
        <span aria-hidden="true" className="mx-1 hidden h-6 w-px bg-border lg:block" />
        <ObservationBadge />
      </div>
    </header>
  );
}
