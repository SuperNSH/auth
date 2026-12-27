import type { Signal } from "nsh";
import type { AuthError } from "./errors";
import type { Platform } from "./platform";
import type { ProviderId } from "./providers";

export type { AuthErrorCode } from "./errors";
export type { ProviderId } from "./providers";


export type AuthStatus = "idle" | "authorizing" | "exchanging" | "authenticated" | "refreshing" | "error";

export interface Session {
  provider: ProviderId;
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  authorizationCode?: string;
  expiresAt: number;
  scope: string;
}

export const EXPIRY_TOLERANCE_MS = 60_000;

export function sessionExpired(session: Session, nowMs: number): boolean {
  return session.expiresAt !== 0 && nowMs + EXPIRY_TOLERANCE_MS >= session.expiresAt;
}

export interface UserInfo {
  id: string;
  name?: string;
  email?: string;
  picture?: string;
  raw: unknown;
}

export interface ProviderSettings {
  clientId?: string;
  redirectUri?: string;
  returnUri?: string;
  brokerUrl?: string;
}

export interface AuthConfig {
  clientId: string;
  redirectUri: string;
  returnUri?: string;
  providers?: Partial<Record<ProviderId, ProviderSettings>>;
  oidc?: { issuer: string };
  scopes?: Partial<Record<ProviderId, string[]>>;
  mockBaseUrl?: string;
  brokerUrl?: string;
  nativeAudiences?: { google?: string; apple?: string; facebook?: string };
  storage?: "auto" | "host" | "native" | "memory";
  clock?: { nowMs(): number };
  onAuthorizeUrl?: (url: string) => void;
  timeoutMs?: number;
  ephemeral?: boolean;
  platform?: Platform;
}

export interface Auth {
  session: Signal<Session | null>;
  user: Signal<UserInfo | null>;
  status: Signal<AuthStatus>;
  error: Signal<AuthError | null>;
  signIn(provider: ProviderId): Promise<void>;
  signInNative(provider: ProviderId, options?: { audience?: string }): Promise<void>;
  handleRedirect(url: string): Promise<void>;
  cancel(): void;
  resume(): Promise<void>;
  discover(provider: ProviderId): Promise<void>;
  refresh(): Promise<void>;
  signOut(): Promise<void>;
}

export interface SessionStore {
  load(): Promise<Session | null>;
  save(session: Session): Promise<void>;
  clear(): Promise<void>;
}
