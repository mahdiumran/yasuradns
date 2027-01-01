import { Outlet, createRootRoute, createRoute, createRouter } from "@tanstack/react-router";
import { AppShell } from "./routes/__root";
import { LoginPage } from "./routes/login";
import { DashboardPage } from "./routes/index";
import { LamanlabuhPage } from "./routes/lamanlabuh";
import { WhitelistPage } from "./routes/whitelist";
import { BlacklistPage } from "./routes/blacklist";
import { BlocklistSourcesPage } from "./routes/blocklist-sources";
import { TrustPage } from "./routes/trust";
import { ConfigHistoryPage } from "./routes/config-history";
import { AccountPage } from "./routes/account";
import { ClientsPage } from "./routes/clients";
import { ForwarderPage } from "./routes/forwarder";
import { ResolverPage } from "./routes/resolver";
import { SmartDNSPage } from "./routes/smartdns";
import { SmartDNSUpstreamPage } from "./routes/smartdns-upstream";
import { HostsPage } from "./routes/hosts";
import { InspectorPage } from "./routes/inspector";
import { OptionsPage } from "./routes/options";
import { UsersPage } from "./routes/users";
import { AuditPage } from "./routes/audit";
import { DocsPage } from "./routes/docs";
import { SecurityPage } from "./routes/security";
import { StatisticsPage } from "./routes/statistics";
import { RequestsPage } from "./routes/requests";
import { ActivityPage } from "./routes/activity";
import { MaintenancePage } from "./routes/maintenance";
import { ImportPage } from "./routes/import";

const rootRoute = createRootRoute({
  component: () => <Outlet />,
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  component: LoginPage,
});

const appRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "app",
  component: AppShell,
});

const dashboardRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/",
  component: DashboardPage,
});

const lamanlabuhRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/lamanlabuh",
  component: LamanlabuhPage,
});

const whitelistRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/whitelist",
  component: WhitelistPage,
});

const blacklistRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/blacklist",
  component: BlacklistPage,
});

const blocklistSourcesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/blocklist/sources",
  component: BlocklistSourcesPage,
});

const trustRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/trust",
  component: TrustPage,
});

const clientsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/clients",
  component: ClientsPage,
});

const smartDNSRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/smartdns",
  component: SmartDNSPage,
});

const smartDNSUpstreamRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/smartdns-upstream",
  component: SmartDNSUpstreamPage,
});

const forwarderRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/forwarder",
  component: ForwarderPage,
});

const resolverRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/resolver",
  component: ResolverPage,
});

const hostsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/hosts",
  component: HostsPage,
});

const inspectorRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/inspector",
  component: InspectorPage,
});

const optionsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/options",
  component: OptionsPage,
});

const auditRoute = createRoute({ getParentRoute: () => appRoute, path: "/audit", component: AuditPage });

const docsRoute = createRoute({ getParentRoute: () => appRoute, path: "/docs", component: DocsPage });

const usersRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/users",
  component: UsersPage,
});

const securityRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/security",
  component: SecurityPage,
});

const maintenanceRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/maintenance",
  component: MaintenancePage,
});

const importRoute = createRoute({ getParentRoute: () => appRoute, path: "/import", component: ImportPage });
const statisticsRoute = createRoute({ getParentRoute: () => appRoute, path: "/statistics", component: StatisticsPage });
const requestsRoute = createRoute({ getParentRoute: () => appRoute, path: "/requests", component: RequestsPage });
const activityRoute = createRoute({ getParentRoute: () => appRoute, path: "/activity", component: ActivityPage });

const historyRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/config/history",
  component: ConfigHistoryPage,
});

const accountRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/account",
  component: AccountPage,
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  appRoute.addChildren([
    dashboardRoute,
    whitelistRoute,
    blacklistRoute,
    blocklistSourcesRoute,
    trustRoute,
    lamanlabuhRoute,
    clientsRoute,
    forwarderRoute,
    smartDNSRoute,
    smartDNSUpstreamRoute,
    resolverRoute,
    hostsRoute,
    inspectorRoute,
    optionsRoute,
    usersRoute,
    auditRoute,
    docsRoute,
    securityRoute,
    maintenanceRoute,
    importRoute,
    statisticsRoute,
    requestsRoute,
    activityRoute,
    historyRoute,
    accountRoute,
  ]),
]);

export const router = createRouter({
  routeTree,
  defaultPreload: "intent",
  defaultPreloadStaleTime: 0,
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
