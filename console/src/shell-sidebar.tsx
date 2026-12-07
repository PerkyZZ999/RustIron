// W890 (item 129): split from shell.tsx. The sidebar.
import { Link } from "@/components/console/link";
import { CircleCheck, ClockAlert, ServerOff, UserRound, X } from "lucide-react";
import { type ReactNode, Suspense, lazy } from "react";
import { BrandLockup, BrandMark } from "@/components/console/brand-logo";
import { cn } from "@/lib/utils";
import { useAuth } from "./auth-context";
import { hostLabel, useData } from "./data";
import { ageText } from "./page-parts";
import { NavLink, current, navGroups, utilities } from "./shell-nav";
import { SourceBadge } from "./shell-theme";

// Lazy-loaded gates keep sign-in/setup forms and `uqr` out of the signed-in entry bundle.
const LazyAuthGate = lazy(() =>
  import("./auth-gate").then((mod) => ({ default: mod.StandaloneAuthGate })),
);
const LazySecondFactorSetupGate = lazy(() =>
  import("./second-factor-setup").then((mod) => ({ default: mod.SecondFactorSetupGate })),
);

function userInitials(name: string): string {
  const letters = name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? "")
    .join("");
  return letters || "OP";
}

function SourceStatusIcon() {
  const { source } = useData();
  if (source.kind === "unavailable" && source.notEnrolled) {
    return <ServerOff aria-hidden="true" className="size-3 shrink-0 text-warning" />;
  }
  if (source.kind === "live" && source.stale) {
    return <ClockAlert aria-hidden="true" className="size-3 shrink-0 text-warning" />;
  }
  return <CircleCheck aria-hidden="true" className="size-3 shrink-0 text-success" />;
}

function operatorCardInfo(
  source: ReturnType<typeof useData>["source"],
  backend: ReturnType<typeof useData>["backend"],
  user: { name: string; role: string } | null,
) {
  return {
    host: hostLabel(source),
    href: user ? "/users" : "/login",
    name: user ? user.name : "Operator",
    roleLabel: user ? user.role : "Local session",
    initials: user ? userInitials(user.name) : null,
    modeLabel: backend?.write_workflows_enabled
      ? "Rustiron Console · signed apply"
      : "Rustiron Console · read-only",
  };
}

function SidebarOperatorCard({ onNavigate }: { onNavigate: () => void }) {
  const { source, backend } = useData();
  const { status } = useAuth();
  const info = operatorCardInfo(source, backend, status?.session?.user ?? null);

  return (
    <div className="sidebar-foot mt-3 rounded-control border border-border bg-subtle p-3 text-xs">
      <Link
        to={info.href}
        onClick={onNavigate}
        className="flex items-center gap-2.5 rounded-md transition-colors hover:no-underline"
      >
        <span className="sr-only">Console account</span>
        <span
          aria-hidden="true"
          className="grid size-7 shrink-0 place-items-center rounded-full border border-border bg-raised text-xs font-semibold text-foreground"
        >
          {info.initials ?? <UserRound className="size-3.5" strokeWidth={1.75} />}
        </span>
        <span className="min-w-0 flex-1 leading-tight">
          <span className="block truncate font-medium text-foreground">{info.name}</span>
          <span className="block truncate text-muted-foreground">
            {info.roleLabel} · <span translate="no">{info.host}</span>
          </span>
        </span>
      </Link>
      <div className="mt-2.5 border-t border-border pt-2 text-[11px] leading-4 text-muted-foreground">
        <div className="truncate">{info.modeLabel}</div>
        <div className="mt-0.5 flex items-center gap-1.5">
          <SourceStatusIcon />
          <SourceBadge />
        </div>
      </div>
    </div>
  );
}

function observationMeta(source: ReturnType<typeof useData>["source"]): {
  hostId: string;
  statusLine: string;
  tone: string;
} {
  if (source.kind === "live") {
    return {
      hostId: source.host.host_id,
      statusLine: source.stale ? "Observation stale" : `Observed ${ageText(source.observedAt)}`,
      tone: source.stale ? "text-warning" : "text-success",
    };
  }
  if (source.kind === "unavailable") {
    return {
      hostId: hostLabel(source),
      statusLine: source.notEnrolled ? "Not enrolled" : "Unavailable",
      tone: "text-destructive",
    };
  }
  // W732 (QA-01): a loading source is the real host, not the sample.
  if (source.kind === "loading") {
    return { hostId: hostLabel(source), statusLine: "Checking…", tone: "text-muted-foreground" };
  }
  return { hostId: "lab-01", statusLine: "Fixture · 38 s ago", tone: "text-success" };
}

export function ObservationBadge() {
  const { source } = useData();
  const { hostId, statusLine, tone } = observationMeta(source);

  const isLiveFresh = source.kind === "live" && !source.stale;

  return (
    <div
      className="hidden items-center gap-2 rounded-control border border-border bg-subtle px-2.5 py-1.5 lg:flex"
      aria-label={`Host ${hostId}, ${statusLine}`}
    >
      {isLiveFresh ? (
        <span aria-hidden="true" className="dot ok live-dot-pulse" />
      ) : (
        <CircleCheck aria-hidden="true" className={cn("size-3.5 shrink-0", tone)} strokeWidth={2} />
      )}
      <div className="flex flex-col leading-tight">
        <span className="font-mono text-xs font-medium text-foreground" translate="no">
          {hostId}
        </span>
        <span className="text-[11px] text-muted-foreground">{statusLine}</span>
      </div>
    </div>
  );
}

function isUnitTestDom(): boolean {
  return typeof navigator !== "undefined" && /HappyDOM/i.test(navigator.userAgent);
}

function SessionCheckingScreen() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-background text-foreground">
      <main id="main" className="flex flex-col items-center gap-3 text-center">
        <BrandMark className="size-10" />
        <h1 className="sr-only">Loading RustIron Console</h1>
        <span className="text-sm text-muted-foreground" role="status">
          Checking session…
        </span>
      </main>
    </div>
  );
}

/**
 * The full screen shown instead of the Console, or null: the session check, the
 * sign-in gate, or (W729) the second-factor setup of an Admin without one.
 */
export function authGateScreen(
  status: ReturnType<typeof useAuth>["status"],
  resolved: boolean,
  themeControl: ReactNode,
): ReactNode | null {
  // W648: Do not flash the Console sidebar/topbar while initial auth status resolves in a browser.
  if (!resolved && !isUnitTestDom()) {
    return <SessionCheckingScreen />;
  }
  // W648: Full-screen standalone auth gate — zero sidebar, topbar, search, or host data when signed out.
  if (status?.auth_required && !status.session) {
    return (
      <Suspense fallback={<SessionCheckingScreen />}>
        <LazyAuthGate themeControl={themeControl} />
      </Suspense>
    );
  }
  if (status?.session?.user.role === "admin" && !status.session.user.twoFactorEnabled) {
    return (
      <Suspense fallback={<SessionCheckingScreen />}>
        <LazySecondFactorSetupGate themeControl={themeControl} />
      </Suspense>
    );
  }
  return null;
}

export function ConsoleSidebar({
  path,
  navOpen,
  onNavigate,
  onClose,
}: {
  path: string;
  navOpen: boolean;
  onNavigate: () => void;
  onClose: () => void;
}) {
  return (
    <nav
      className="sidebar glass-shell border-r border-border scrollbar-thin"
      id="sidebar"
      aria-label="Primary"
    >
      <div className="flex items-center justify-between gap-2 pb-2">
        <Link
          className="flex min-w-0 items-center gap-2 rounded-control px-2 py-1.5 transition-colors hover:bg-hover hover:no-underline"
          to="/"
          onClick={onNavigate}
          aria-label="RustIron Operations Console"
        >
          <BrandLockup className="h-7 w-auto shrink-0" />
          <span className="sr-only">RustIron Operations Console</span>
        </Link>
        {navOpen ? (
          <button
            type="button"
            aria-label="Close navigation menu"
            onClick={onClose}
            className="grid size-8 shrink-0 cursor-pointer place-items-center rounded-control text-muted-foreground transition-colors hover:bg-hover hover:text-foreground md:hidden"
          >
            <X aria-hidden="true" className="size-4" />
          </button>
        ) : null}
      </div>
      <div className="mt-1 flex flex-col gap-1">
        {navGroups.map((group) => (
          <div key={group.heading ?? "top"} className={group.heading ? "pt-3" : undefined}>
            {group.heading ? (
              <div className="px-3 pb-1.5 text-xs font-medium text-muted-foreground">
                {group.heading}
              </div>
            ) : null}
            <ul className="flex flex-col gap-0.5">
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  {...item}
                  selected={current(path, item.to, item.match)}
                  onNavigate={onNavigate}
                />
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="mt-auto pt-5">
        <div className="border-t border-border pt-3">
          <ul className="flex flex-col gap-0.5">
            {utilities.map((item) => (
              <NavLink
                key={item.to}
                {...item}
                selected={current(path, item.to, "prefix")}
                onNavigate={onNavigate}
              />
            ))}
          </ul>
        </div>
        <SidebarOperatorCard onNavigate={onNavigate} />
      </div>
    </nav>
  );
}
