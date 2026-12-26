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
