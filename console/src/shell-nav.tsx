// W890 (item 129): split from shell.tsx. Navigation and breadcrumbs.
import { Link } from "@/components/console/link";
import {
  Activity,
  ArrowLeftRight,
  Bell,
  BookOpen,
  Box,
  Clock,
  Database,
  FileText,
  Gauge,
  Globe,
  History,
  House,
  Link2,
  ListChecks,
  Mail,
  RefreshCw,
  Server,
  Settings,
  Shield,
  Users,
  type LucideIcon,
  ScrollText,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { kbArticleTitle } from "./kb-index";

export type Mode = "light" | "dark";

type NavItem = {
  to: string;
  label: string;
  icon: LucideIcon;
  match: "exact" | "prefix";
};

export const navGroups: { heading?: string; items: NavItem[] }[] = [
  {
    items: [{ to: "/", label: "Overview", icon: House, match: "exact" }],
  },
  {
    heading: "Hosting",
    items: [
      { to: "/sites", label: "Websites", icon: Globe, match: "prefix" },
      { to: "/apps", label: "Apps", icon: Box, match: "prefix" },
      { to: "/databases", label: "Databases", icon: Database, match: "prefix" },
      { to: "/migration", label: "Migration", icon: ArrowLeftRight, match: "prefix" },
    ],
  },
  {
    heading: "Domains & mail",
    items: [
      { to: "/domains", label: "Domains", icon: Link2, match: "prefix" },
      { to: "/mail", label: "Email", icon: Mail, match: "prefix" },
    ],
  },
  {
    heading: "Safety",
    items: [
      { to: "/recovery", label: "Backups", icon: History, match: "prefix" },
      { to: "/operations", label: "Operations", icon: Activity, match: "prefix" },
      { to: "/activity", label: "Activity", icon: ScrollText, match: "prefix" },
    ],
  },
  {
    heading: "Host",
    items: [
      { to: "/host/metrics", label: "Metrics", icon: Gauge, match: "prefix" },
      { to: "/host/services", label: "Services", icon: Server, match: "prefix" },
      { to: "/host/firewall", label: "Firewall", icon: Shield, match: "prefix" },
      { to: "/host/cron", label: "Cron jobs", icon: Clock, match: "prefix" },
      { to: "/host/logs", label: "Logs", icon: FileText, match: "prefix" },
      { to: "/host/diagnoses", label: "Diagnoses", icon: ListChecks, match: "prefix" },
      { to: "/host/alerts", label: "Alerts", icon: Bell, match: "prefix" },
      { to: "/host/updates", label: "Updates", icon: RefreshCw, match: "prefix" },
    ],
  },
];

export const utilities = [
  { to: "/users", label: "Users", icon: Users },
  { to: "/settings", label: "Settings", icon: Settings },
  { to: "/help", label: "Docs & KB", icon: BookOpen },
];

const segmentLabels: Record<string, string> = {
  host: "Host",
  new: "New",
  dns: "DNS",
  emdash: "EmDash",
  cron: "Cron jobs",
  states: "Shared states",
  mail: "Email",
  relay: "Relay",
  users: "Users & access",
  help: "Docs & KB",
  sites: "Websites",
  recovery: "Backups",
};

/**
 * W753 (QA-22): the fixed words of the route paths in router.tsx. Only these are
 * title-cased; any other segment is a value (a hostname, site ID, or slug) and
 * shows as written. shell.test checks this list against the routes.
 */
export const ROUTE_WORDS = new Set([
  "activity",
  "alerts",
  "apps",
  "artifacts",
  "configuration",
  "cron",
  "databases",
  "diagnoses",
  "dns",
  "drafts",
  "domains",
  "emdash",
  "evidence",
  "firewall",
  "help",
  "host",
  "login",
  "logs",
  "mail",
  "maintenance",
  "metrics",
  "migration",
  "new",
  "operations",
  "plans",
  "recovery",
  "relay",
  "review",
  "schedules",
  "services",
  "settings",
  "sites",
  "states",
  "store",
  "submit",
  "updates",
  "users",
]);

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

export function formatSegment(segment: string): string {
  const kbTitle = kbArticleTitle(segment);
  if (kbTitle) return kbTitle;
  if (!ROUTE_WORDS.has(segment)) return decodeSegment(segment);
  return segmentLabels[segment] ?? segment.charAt(0).toUpperCase() + segment.slice(1);
}

export function breadcrumbFor(pathname: string): { label: string; href?: string }[] {
  if (pathname === "/") return [{ label: "Host overview" }];
  const segments = pathname.split("/").filter(Boolean);
  let href = "";
  return segments.map((segment, index) => {
    href += `/${segment}`;
    const isLast = index === segments.length - 1;
    return { label: formatSegment(segment), href: isLast ? undefined : href };
  });
}

export function current(path: string, to: string, match: "exact" | "prefix") {
  if (to === "/") return path === "/";
  if (match === "exact") return path === to;
  if (to === "/operations") return path.startsWith("/operations") || path.startsWith("/plans");
  return path === to || path.startsWith(`${to}/`);
}

export function NavLink({
  to,
  label,
  icon: Icon,
  selected,
  onNavigate,
}: {
  to: string;
  label: string;
  icon: LucideIcon;
  selected: boolean;
  onNavigate: () => void;
}) {
  return (
    <li>
      <Link
        to={to}
        onClick={onNavigate}
        aria-current={selected ? "page" : undefined}
        className={cn(
          "group relative flex h-9 items-center gap-3 rounded-control px-3 text-sm transition-colors duration-150 ease-out hover:no-underline",
          selected
            ? "bg-selection font-medium text-foreground"
            : "font-normal text-muted-foreground hover:bg-hover hover:text-foreground",
        )}
      >
        {selected ? (
          <span
            aria-hidden="true"
            className="absolute inset-y-2 left-0 w-0.5 rounded-full bg-primary"
          />
        ) : null}
        <Icon
          aria-hidden="true"
          className={cn(
            "size-4.5 shrink-0 transition-colors duration-150",
            selected ? "text-foreground" : "text-muted-foreground group-hover:text-foreground",
          )}
          strokeWidth={selected ? 2 : 1.75}
        />
        <span className="truncate">{label}</span>
      </Link>
    </li>
  );
}
