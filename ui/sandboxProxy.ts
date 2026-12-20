const FORBIDDEN_QUERY_PARAMS = new Set([
  'token',
  'access_token',
  'bearer',
  'ipc_token',
  'auth',
  'api_key',
  'key',
]);

export type SandboxEnv = Record<string, string | undefined>;

export interface SandboxProxyRequest {
  method?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface SandboxProxyTargetRequest {
  setHeader(name: string, value: string): void;
  removeHeader(name: string): void;
}

export interface SandboxProxyHooks {
  on(event: 'proxyReq', listener: (proxyReq: SandboxProxyTargetRequest) => void): void;
}

export interface SandboxProxyRule {
  target: string;
  changeOrigin: boolean;
  timeout: number;
  proxyTimeout: number;
  bypass(req: SandboxProxyRequest): false | undefined;
  configure(proxy: SandboxProxyHooks): void;
}

function hasForbiddenQueryParam(rawUrl: string | undefined): boolean {
  if (!rawUrl || !rawUrl.includes('?')) return false;
  try {
    const parsed = new URL(rawUrl, 'http://127.0.0.1');
    for (const key of parsed.searchParams.keys()) {
      if (FORBIDDEN_QUERY_PARAMS.has(key.toLowerCase())) {
        return true;
      }
    }
  } catch {
    return true;
  }
  return false;
}

function readProcessEnv(): SandboxEnv {
  return (globalThis as unknown as { process?: { env?: SandboxEnv } }).process?.env ?? {};
}

// Only dev_all.sh's synthetic sandbox dev server may use this browser bridge.
// The bearer token stays strictly in the Vite dev proxy process; never expose
// it via VITE_* or define, and never enable during `vite build`.
export function createSandboxProxy(
  env: SandboxEnv = readProcessEnv(),
): Record<string, SandboxProxyRule> | undefined {
  const {
    PANOPOCKETS_ENV,
    PANOPOCKETS_IPC_TOKEN: token,
    PANOPOCKETS_UI_URL: ui,
    PANOPOCKETS_DAEMON_URL: target,
  } = env;
  if (PANOPOCKETS_ENV !== 'sandbox' || !token || !ui || !target) return undefined;
  for (const url of [ui, target]) {
    if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(url) || new URL(url).origin !== url) {
      throw new Error('Sandbox IPC requires explicit IPv4 loopback origins');
    }
  }
  const uiHost = new URL(ui).host;
  return {
    '^/api/v1/': {
      target,
      changeOrigin: true,
      timeout: 0,
      proxyTimeout: 0,
      bypass(req) {
        const headers = req.headers;
        const method = req.method ?? '';
        const originValid =
          method === 'POST'
            ? headers.origin === ui
            : headers.origin === undefined || headers.origin === ui;
        if (
          headers.host !== uiHost ||
          headers['sec-fetch-site'] !== 'same-origin' ||
          headers['x-panopockets-client'] !== 'browser' ||
          !originValid ||
          !['GET', 'POST'].includes(method) ||
          hasForbiddenQueryParam(req.url)
        ) {
          return false;
        }
        return undefined;
      },
      configure(proxy) {
        proxy.on('proxyReq', (request) => {
          request.setHeader('Authorization', `Bearer ${token}`);
          request.removeHeader('cookie');
        });
      },
    },
  };
}
