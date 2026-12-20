import { useEffect, useState } from 'react';
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useNavigate,
} from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ShieldOff } from 'lucide-react';
import { ApiError } from './api/client';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { getPortalConfig, isPlaygroundEnabled } from './config/brand';
import { Layout } from './components/Layout';
import { RateLimitBanner } from './components/RateLimitBanner';
import { Alert, Button, EmptyState } from './components/ui';
import { AuditPage } from './pages/AuditPage';
import { ClusterPage } from './pages/ClusterPage';
import { KeysPage } from './pages/KeysPage';
import { LoginPage } from './pages/LoginPage';
import { NamespacesPage } from './pages/NamespacesPage';
import { PlaygroundPage } from './pages/PlaygroundPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { TokensPage } from './pages/TokensPage';

function PlaygroundDisabledGuard() {
  const navigate = useNavigate();

  return (
    <div className="space-y-4">
      <Alert variant="warning" title="Crypto Playground Disabled">
        The interactive Crypto Playground is disabled in this environment (
        <code>enablePlayground=false</code>). Enable{' '}
        <code>PORTAL_ENABLE_PLAYGROUND=true</code> in dev or staging deployments to
        access it.
      </Alert>
      <EmptyState
        icon={<ShieldOff className="h-5 w-5" aria-hidden="true" />}
        title="Playground route is blocked"
        description="Data-plane evaluation in the browser is turned off by runtime policy."
        action={
          <Button variant="secondary" onClick={() => navigate('/')}>
            Return to Cluster Overview
          </Button>
        }
      />
    </div>
  );
}

function PortalShell() {
  const { isAuthenticated } = useAuth();
  const [showClusterLifecycle, setShowClusterLifecycle] = useState(false);
  const playgroundEnabled = isPlaygroundEnabled();

  useEffect(() => {
    if (isAuthenticated) {
      setShowClusterLifecycle(false);
    }
  }, [isAuthenticated]);

  if (!isAuthenticated) {
    if (showClusterLifecycle) {
      return (
        <div className="min-h-screen bg-[var(--tc-bg)] px-4 py-8 text-[var(--tc-text)]">
          <div className="mx-auto max-w-4xl">
            <ClusterPage
              unauthenticatedOnly
              onBackToLogin={() => setShowClusterLifecycle(false)}
            />
          </div>
        </div>
      );
    }

    return (
      <LoginPage
        onOpenClusterLifecycle={() => setShowClusterLifecycle(true)}
      />
    );
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<ClusterPage />} />
        <Route path="/namespaces" element={<NamespacesPage />} />
        <Route path="/keys" element={<KeysPage />} />
        <Route path="/policies" element={<PoliciesPage />} />
        <Route path="/tokens" element={<TokensPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route
          path="/playground"
          element={
            playgroundEnabled ? <PlaygroundPage /> : <PlaygroundDisabledGuard />
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

function AuthAndRouterShell() {
  const navigate = useNavigate();

  return (
    <AuthProvider onClusterSealed={() => navigate('/')}>
      <RateLimitBanner />
      <PortalShell />
    </AuthProvider>
  );
}

export interface AppProps {
  queryClient?: QueryClient;
}

const NON_RETRYABLE_HTTP_STATUSES = new Set([
  400, 401, 403, 404, 409, 412, 422, 429,
]);

export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (
    error instanceof ApiError &&
    NON_RETRYABLE_HTTP_STATUSES.has(error.status)
  ) {
    return false;
  }
  return failureCount < 1;
}

export function App({ queryClient: injectedClient }: AppProps = {}) {
  const [defaultClient] = useState(
    () =>
      injectedClient ??
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: shouldRetryQuery,
            refetchOnWindowFocus: false,
          },
        },
      }),
  );

  useEffect(() => {
    const config = getPortalConfig();
    document.title = `${config.brandName} — Admin Portal`;
  }, []);

  return (
    <QueryClientProvider client={defaultClient}>
      <BrowserRouter>
        <AuthAndRouterShell />
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
