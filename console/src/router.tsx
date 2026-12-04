import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { Link } from "@/components/console/link";
import { SearchX } from "lucide-react";

import { type AppTab, APP_TABS } from "./app-tabs";
import { lazyPage } from "./lazy-page";
import { Shell } from "./shell";
import { EmptyState, Page, PageSkeleton } from "./ui";
import { morphPath, reducedMotion, setPendingMorph } from "./view-transitions";

// W707 (follow-up 32): each page module loads with its first route, so the
// first load holds only the shell and the page it opens.
const loadAccountsPages = () => import("./accounts-pages");
const LoginPage = lazyPage(loadAccountsPages, "LoginPage");
const UsersPage = lazyPage(loadAccountsPages, "UsersPage");

const loadDatabasesAndSiteOps = () => import("./databases-and-site-ops");
const DatabasesPage = lazyPage(loadDatabasesAndSiteOps, "DatabasesPage");

const loadHostingWizards = () => import("./hosting-wizards");
const AddDomainPage = lazyPage(loadHostingWizards, "AddDomainPage");
const CreateWebsitePage = lazyPage(loadHostingWizards, "CreateWebsitePage");

const loadKbPages = () => import("./kb-pages");
const KnowledgeBaseArticlePage = lazyPage(loadKbPages, "KnowledgeBaseArticlePage");
const KnowledgeBaseHomePage = lazyPage(loadKbPages, "KnowledgeBaseHomePage");

const loadMailPages = () => import("./mail-pages");
const EmailManagementPage = lazyPage(loadMailPages, "EmailManagementPage");

const loadOpsViews = () => import("./ops-views");
const HostAlertsPage = lazyPage(loadOpsViews, "HostAlertsPage");
const HostFirewallPage = lazyPage(loadOpsViews, "HostFirewallPage");
const SiteMaintenancePage = lazyPage(loadOpsViews, "SiteMaintenancePage");

const loadHostPages = () => import("./host-pages");
const HostMetrics = lazyPage(loadHostPages, "HostMetrics");
const HostServices = lazyPage(loadHostPages, "HostServices");
const Overview = lazyPage(loadHostPages, "Overview");

const loadSitePages = () => import("./site-pages");
const SiteConfiguration = lazyPage(loadSitePages, "SiteConfiguration");
const SiteOperations = lazyPage(loadSitePages, "SiteOperations");
const SiteOverview = lazyPage(loadSitePages, "SiteOverview");
const SiteRecovery = lazyPage(loadSitePages, "SiteRecovery");
const SitesPage = lazyPage(loadSitePages, "SitesPage");

const loadOperationPages = () => import("./operation-pages");
const OperationDetail = lazyPage(loadOperationPages, "OperationDetail");
const OperationsPage = lazyPage(loadOperationPages, "OperationsPage");
const PlanDetail = lazyPage(loadOperationPages, "PlanDetail");

const loadRecoveryPages = () => import("./recovery-pages");
const ArtifactPage = lazyPage(loadRecoveryPages, "ArtifactPage");
const ReceiptPage = lazyPage(loadRecoveryPages, "ReceiptPage");
const RecoveryPage = lazyPage(loadRecoveryPages, "RecoveryPage");

const loadSettingsPages = () => import("./settings-pages");
const SettingsPage = lazyPage(loadSettingsPages, "SettingsPage");
const StatesPage = lazyPage(loadSettingsPages, "StatesPage");

const loadPlanWorkflow = () => import("./plan-workflow");
const PlanNew = lazyPage(loadPlanWorkflow, "PlanNew");
const PlanReview = lazyPage(loadPlanWorkflow, "PlanReview");
const PlanSubmit = lazyPage(() => import("./plan-submit"), "PlanSubmit");
const AgentDraftPage = lazyPage(() => import("./agent-drafts"), "AgentDraftPage");
const ActivityPage = lazyPage(() => import("./activity-page"), "ActivityPage");

const loadPlatformPages = () => import("./platform-pages");
const AppDetailPage = lazyPage(loadPlatformPages, "AppDetailPage");
const AppsPage = lazyPage(loadPlatformPages, "AppsPage");
const DomainsPage = lazyPage(loadPlatformPages, "DomainsPage");
const HostDiagnosesPage = lazyPage(loadPlatformPages, "HostDiagnosesPage");
const HostUpdatesPage = lazyPage(loadPlatformPages, "HostUpdatesPage");
const MigrationPage = lazyPage(loadPlatformPages, "MigrationPage");

const loadPlatformSubviews = () => import("./platform-subviews");
const DomainDetailPage = lazyPage(loadPlatformSubviews, "DomainDetailPage");
const DomainDnsPage = lazyPage(loadPlatformSubviews, "DomainDnsPage");
const EmDashMigrationDetailPage = lazyPage(loadPlatformSubviews, "EmDashMigrationDetailPage");
const RecoverySchedulesPage = lazyPage(loadPlatformSubviews, "RecoverySchedulesPage");
const RecoveryStorePage = lazyPage(loadPlatformSubviews, "RecoveryStorePage");

const loadServerOpsPages = () => import("./server-ops-pages");
const HostCronPage = lazyPage(loadServerOpsPages, "HostCronPage");
const HostLogsPage = lazyPage(loadServerOpsPages, "HostLogsPage");

const rootRoute = createRootRoute({
  component: () => (
    <Shell>
      <Outlet />
    </Shell>
  ),
  notFoundComponent: NotFoundPage,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: Overview,
});

const metricsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/metrics",
  component: HostMetrics,
});

const servicesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/services",
  component: HostServices,
});

const diagnosesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/diagnoses",
  component: HostDiagnosesPage,
});

const updatesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/updates",
  component: HostUpdatesPage,
});

const alertsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/alerts",
  component: HostAlertsPage,
});

const firewallRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/firewall",
  component: HostFirewallPage,
});

const cronRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/cron",
  component: HostCronPage,
});

const logsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/host/logs",
  component: HostLogsPage,
});

const mailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/mail",
  component: () => <EmailManagementPage initialTab="mailboxes" />,
});

const mailRelayRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/mail/relay",
  component: () => <EmailManagementPage initialTab="relay" />,
});

const appsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/apps",
  component: AppsPage,
});

const databasesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/databases",
  component: DatabasesPage,
});

const appDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/apps/$appId",
  validateSearch: (search: Record<string, unknown>): { tab?: AppTab } => {
    const tab = APP_TABS.find((key) => key === search.tab);
    return tab ? { tab } : {};
  },
  component: function AppDetailRoute() {
    const { appId } = appDetailRoute.useParams();
    // An unknown ?tab= opens Overview (the router's loose link match used to hide this).
    const search = appDetailRoute.useSearch();
    const tab = APP_TABS.find((key) => key === search.tab) ?? "overview";
    return <AppDetailPage appId={appId} tab={tab} />;
  },
});

const domainsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/domains",
  component: DomainsPage,
});

const domainNewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/domains/new",
  component: AddDomainPage,
});

const domainDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/domains/$hostname",
  component: function DomainDetailRoute() {
    const { hostname } = domainDetailRoute.useParams();
    return <DomainDetailPage hostname={hostname} />;
  },
});

const domainDnsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/domains/$hostname/dns",
  component: function DomainDnsRoute() {
    const { hostname } = domainDnsRoute.useParams();
    return <DomainDnsPage hostname={hostname} />;
  },
});

const migrationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/migration",
  component: MigrationPage,
});

const emdashMigrationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/migration/emdash/$migrationId",
  component: function EmDashMigrationRoute() {
    const { migrationId } = emdashMigrationRoute.useParams();
    return <EmDashMigrationDetailPage migrationId={migrationId} />;
  },
});

const sitesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites",
  component: SitesPage,
});

const siteNewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites/new",
  component: CreateWebsitePage,
});

const siteRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites/$siteId",
  component: function SiteRoute() {
    const { siteId } = siteRoute.useParams();
    return <SiteOverview siteId={siteId} />;
  },
});

const siteConfigRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites/$siteId/configuration",
  component: function SiteConfigRoute() {
    const { siteId } = siteConfigRoute.useParams();
    return <SiteConfiguration siteId={siteId} />;
  },
});

const siteMaintenanceRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites/$siteId/maintenance",
  component: function SiteMaintenanceRoute() {
    const { siteId } = siteMaintenanceRoute.useParams();
    return <SiteMaintenancePage siteId={siteId} />;
  },
});

const siteOpsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites/$siteId/operations",
  component: function SiteOpsRoute() {
    const { siteId } = siteOpsRoute.useParams();
    return <SiteOperations siteId={siteId} />;
  },
});

const siteRecoveryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/sites/$siteId/recovery",
  component: function SiteRecoveryRoute() {
    const { siteId } = siteRecoveryRoute.useParams();
    return <SiteRecovery siteId={siteId} />;
  },
});

const operationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/operations",
  component: OperationsPage,
});

const operationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/operations/$operationId",
  component: function OperationRoute() {
    const { operationId } = operationRoute.useParams();
    return <OperationDetail operationId={operationId} />;
  },
});

const planNewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans/new",
  component: PlanNew,
});

const planReviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans/new/review",
  component: PlanReview,
});

const planSubmitRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans/submit",
  component: PlanSubmit,
});

const activityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/activity",
  component: ActivityPage,
});

const agentDraftRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans/drafts/$draftId",
  component: function AgentDraftRoute() {
    const { draftId } = agentDraftRoute.useParams();
    return <AgentDraftPage draftId={draftId} />;
  },
});

const planRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/plans/$planId",
  component: function PlanRoute() {
    const { planId } = planRoute.useParams();
    return <PlanDetail planId={planId} />;
  },
});

const recoveryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/recovery",
  component: RecoveryPage,
});

const recoverySchedulesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/recovery/schedules",
  component: RecoverySchedulesPage,
});

const recoveryStoreRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/recovery/store",
  component: RecoveryStorePage,
});

const artifactRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/recovery/artifacts/$artifactId",
  component: function ArtifactRoute() {
    const { artifactId } = artifactRoute.useParams();
    return <ArtifactPage artifactId={artifactId} />;
  },
});

const receiptRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/recovery/evidence/$receiptId",
  component: function ReceiptRoute() {
    const { receiptId } = receiptRoute.useParams();
    return <ReceiptPage receiptId={receiptId} />;
  },
});

const usersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/users",
  component: UsersPage,
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  component: LoginPage,
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings",
  component: SettingsPage,
});

const helpRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/help",
  component: KnowledgeBaseHomePage,
});

const helpArticleRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/help/$slug",
  component: function HelpArticleRoute() {
    const { slug } = helpArticleRoute.useParams();
    return <KnowledgeBaseArticlePage slug={slug} />;
  },
});

const statesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/states",
  component: StatesPage,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  metricsRoute,
  servicesRoute,
  diagnosesRoute,
  updatesRoute,
  alertsRoute,
  firewallRoute,
  cronRoute,
  logsRoute,
  mailRoute,
  mailRelayRoute,
  sitesRoute,
  siteNewRoute,
  siteRoute,
  siteConfigRoute,
  siteMaintenanceRoute,
  siteOpsRoute,
  siteRecoveryRoute,
  appsRoute,
  databasesRoute,
  appDetailRoute,
  domainsRoute,
  domainNewRoute,
  domainDetailRoute,
  domainDnsRoute,
  migrationRoute,
  emdashMigrationRoute,
  operationsRoute,
  operationRoute,
  planNewRoute,
  planReviewRoute,
  planSubmitRoute,
  agentDraftRoute,
  activityRoute,
  planRoute,
  recoveryRoute,
  recoverySchedulesRoute,
  recoveryStoreRoute,
  artifactRoute,
  receiptRoute,
  usersRoute,
  loginRoute,
  settingsRoute,
  helpRoute,
  helpArticleRoute,
  statesRoute,
]);

export { routeTree };

function pathDepth(pathname: string): number {
  return pathname.split("/").filter(Boolean).length;
}

/**
 * W695 (v0.2 pass 18): the route transition type. Going deeper slides forward,
 * going up slides back, and a same-depth move only fades; a search-only change
 * (such as the app tabs) and reduced motion get no transition.
 */
export function routeTransitionTypes(change: {
  fromLocation?: { pathname: string };
  toLocation: { pathname: string };
  pathChanged: boolean;
}): string[] | false {
  if (!change.pathChanged || reducedMotion()) {
    setPendingMorph(null);
    return false;
  }
  setPendingMorph(morphPath(change.fromLocation?.pathname, change.toLocation.pathname));
  const from = change.fromLocation ? pathDepth(change.fromLocation.pathname) : 0;
  const to = pathDepth(change.toLocation.pathname);
  if (to > from) return ["nav-forward"];
  if (to < from) return ["nav-back"];
  return ["nav-lateral"];
}

/** W718: an address no route matches, inside the shell, with a way back. */
function NotFoundPage() {
  return (
    <Page live>
      <div className="page-head">
        <div>
          <h1>Page not found</h1>
        </div>
      </div>
      <EmptyState
        icon={SearchX}
        title="No Console page has this address"
        description="The link may be mistyped, or the page may have moved. The sidebar and the search palette list every page."
        action={
          <Link to="/" className="btn sm">
            Go to Host overview
          </Link>
        }
      />
    </Page>
  );
}

// Item 97: a page whose code is still loading after 150 ms shows its frame
// (kept 300 ms so it does not flash) instead of a blank area.
export const pendingPage = {
  defaultPendingComponent: PageSkeleton,
  defaultPendingMs: 150,
  defaultPendingMinMs: 300,
};

const router = createRouter({
  routeTree,
  // W707: a page's module starts loading when a link to it is hovered or focused.
  defaultPreload: "intent",
  defaultViewTransition: { types: routeTransitionTypes },
  ...pendingPage,
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

export function AppRouter() {
  return <RouterProvider router={router} />;
}
