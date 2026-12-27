import { host, signal, Storage } from "nsh";
import {
  createAuth,
  type Auth,
  type AuthStatus,
  type Session,
  type UserInfo,
} from "nsh-auth";
import { CLIENT_ID, MOCK_BASE_URL, MOCK_BASE_URL_STORAGE_KEY, REDIRECT_URI, SCOPES } from "./dev/fixtures";
import type { ProviderId } from "./providers";

const CLIENT_STORAGE_KEY = "nsh-auth:demoClient";

export interface DemoClient {
  clientId: string;
  redirectUri: string;
}

export interface DemoAuthConfig extends DemoClient {
  mockBaseUrl: string;
  autoStart: ProviderId | null;
}

async function readSavedClient(): Promise<Partial<DemoClient>> {
  try {
    return JSON.parse((await Storage.getItem(CLIENT_STORAGE_KEY)) ?? "{}") as Partial<DemoClient>;
  } catch {
    return {};
  }
}

function autoStartOf(autoStart: unknown, provider: unknown): ProviderId | null {
  if (typeof autoStart === "string" && autoStart) return autoStart as ProviderId;
  if (autoStart === true && typeof provider === "string" && provider) return provider as ProviderId;
  return null;
}

async function readHostOverrides(): Promise<Partial<DemoAuthConfig>> {
  const merged: Partial<DemoAuthConfig> = await readSavedClient();
  const persisted = await Storage.getItem(MOCK_BASE_URL_STORAGE_KEY);
  if (persisted) merged.mockBaseUrl = persisted;
  const raw = (host.params as Record<string, unknown>).auth;
  const params = (typeof raw === "string" ? JSON.parse(raw) : raw) as Record<string, unknown> | undefined;
  if (params) {
    if (typeof params.mockBaseUrl === "string" && params.mockBaseUrl) merged.mockBaseUrl = params.mockBaseUrl;
    if (typeof params.redirectUri === "string" && params.redirectUri) merged.redirectUri = params.redirectUri;
    if (typeof params.clientId === "string" && params.clientId) merged.clientId = params.clientId;
    const start = autoStartOf(params.autoStart, params.provider);
    if (start) merged.autoStart = start;
  }
  if (host.available()) {
    try {
      const answer = (await host.call("auth.config", { mockBaseUrl: merged.mockBaseUrl ?? undefined })) as
        | Record<string, unknown>
        | null;
      if (answer) {
        if (typeof answer.mockBaseUrl === "string" && answer.mockBaseUrl) merged.mockBaseUrl = answer.mockBaseUrl;
        const start = autoStartOf(answer.autoStart, answer.provider);
        if (start) merged.autoStart = start;
      }
    } catch {
    }
  }
  return merged;
}

const instance = signal<Auth | null>(null);
const config = signal<DemoAuthConfig | null>(null);

export const authReady = (): boolean => instance() !== null;

function requireAuth(): Auth {
  const current = instance();
  if (!current) throw new Error("auth is not ready");
  return current;
}

export const authConfig = (): DemoAuthConfig => {
  const current = config();
  if (!current) throw new Error("auth is not ready");
  return current;
};

function build(current: DemoAuthConfig): Auth {
  return createAuth({
    clientId: current.clientId,
    redirectUri: current.redirectUri,
    mockBaseUrl: current.mockBaseUrl,
  });
}

export function useClient(client: DemoClient): void {
  const next: DemoAuthConfig = {
    ...authConfig(),
    clientId: client.clientId.trim() || CLIENT_ID,
    redirectUri: client.redirectUri.trim() || REDIRECT_URI,
    autoStart: null,
  };
  config.set(next);
  instance.set(build(next));
  const saved: DemoClient = { clientId: next.clientId, redirectUri: next.redirectUri };
  void Storage.setItem(CLIENT_STORAGE_KEY, JSON.stringify(saved)).catch(() => {});
}

export const ownClient = (): boolean => authConfig().clientId !== CLIENT_ID;

export async function initAuth(): Promise<void> {
  if (instance()) return;
  const overrides = await readHostOverrides();
  config.set({
    mockBaseUrl: overrides.mockBaseUrl ?? MOCK_BASE_URL,
    clientId: overrides.clientId ?? CLIENT_ID,
    redirectUri: overrides.redirectUri ?? REDIRECT_URI,
    autoStart: overrides.autoStart ?? null,
  });
  instance.set(build(authConfig()));
  void Storage.setItem(MOCK_BASE_URL_STORAGE_KEY, authConfig().mockBaseUrl).catch(() => {});
}

export const session = (): Session | null => requireAuth().session();
export const user = (): UserInfo | null => requireAuth().user();
export const status = (): AuthStatus => requireAuth().status();
export const authError = (): { code: string; message?: string } | null => requireAuth().error();
export const signIn = (provider: ProviderId): Promise<void> => requireAuth().signIn(provider);
export const handleRedirect = (url: string): Promise<void> => requireAuth().handleRedirect(url);
export const refreshSession = (): Promise<void> => requireAuth().refresh();
export const signOut = (): Promise<void> => requireAuth().signOut();

export const authBusy = (): boolean => status() === "authorizing" || status() === "exchanging";

export function idTokenClaims(): Record<string, unknown> | null {
  const token = session()?.idToken;
  const payload = typeof token === "string" ? token.split(".")[1] : undefined;
  if (!payload) return null;
  try {
    const json = Buffer.from(payload, "base64").toString("utf8");
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function claimInfo(): {
  claims: Record<string, unknown> | null;
  accessTokenTail: string | null;
  refreshTokenPresent: boolean;
} {
  const current = session();
  return {
    claims: idTokenClaims(),
    accessTokenTail: current?.accessToken ? current.accessToken.slice(-4) : null,
    refreshTokenPresent: Boolean(current?.refreshToken),
  };
}
