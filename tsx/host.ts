import { host } from "nsh";
import { AuthError } from "./errors";
import type { Session, SessionStore } from "./types";

export function hostAvailable(): boolean {
  return host.available();
}

export class HostStore implements SessionStore {
  constructor(private readonly key: string) {}

  async load(): Promise<Session | null> {
    try {
      const answer = await host.call<{ value: Session | string | null }>("auth.store.load", { key: this.key });
      if (typeof answer.value !== "string") return answer.value ?? null;
      try {
        return (JSON.parse(answer.value) as Session) ?? null;
      } catch {
        return null;
      }
    } catch (error) {
      throw new AuthError("store_error", `auth.store.load failed: ${String(error)}`);
    }
  }

  async save(session: Session): Promise<void> {
    try {
      await host.call("auth.store.save", { key: this.key, value: JSON.stringify(session) });
    } catch (error) {
      throw new AuthError("store_error", `auth.store.save failed: ${String(error)}`);
    }
  }

  async clear(): Promise<void> {
    try {
      await host.call("auth.store.clear", { key: this.key });
    } catch (error) {
      throw new AuthError("store_error", `auth.store.clear failed: ${String(error)}`);
    }
  }
}

export async function hostAuthorize(url: string, scheme: string, provenance?: AuthorizeProvenance): Promise<string | null> {
  try {
    const answer = await host.call<{ callbackUrl: string }>("auth.authorize", { url, scheme, ...provenance });
    if (typeof answer.callbackUrl !== "string" || !answer.callbackUrl) {
      throw new Error("the host returned no callbackUrl");
    }
    return answer.callbackUrl;
  } catch (error) {
    if (channelAbsent(error)) return null;
    if (hostCancelled(error)) throw new AuthError("access_denied", "the sign-in was cancelled");
    throw new AuthError("no_launcher", `auth.authorize failed: ${String(error)}`);
  }
}

export function hostCancelled(cause: unknown): boolean {
  const message = cause instanceof Error ? cause.message : String(cause);
  return message === "cancelled" || message.startsWith("cancelled");
}

export async function hostStoreAnswers(key: string): Promise<boolean> {
  try {
    await host.call("auth.store.load", { key });
    return true;
  } catch (error) {
    return !channelAbsent(error);
  }
}

export async function hostSignOutNative(provider: NativeSignInProvider): Promise<boolean> {
  if (!hostAvailable()) return false;
  try {
    await host.call("auth.nativeSignOut", { provider });
    return true;
  } catch (error) {
    if (channelAbsent(error)) return false;
    throw new AuthError("unknown", `auth.nativeSignOut failed: ${String(error)}`);
  }
}

export interface AuthorizeProvenance {
  verifier?: string;
  state?: string;
  provider?: string;
}

export interface PendingAuthorize extends AuthorizeProvenance {
  scheme: string;
  url?: string;
  callbackUrl?: string;
}

export async function loadPendingAuthorize(): Promise<PendingAuthorize | null> {
  if (!hostAvailable()) return null;
  try {
    const answer = await host.call<PendingAuthorize | null>("auth.pendingAuthorize", {});
    if (!answer || typeof answer !== "object" || Object.keys(answer).length === 0) return null;
    return answer;
  } catch {
    return null;
  }
}

export async function clearPendingAuthorize(): Promise<void> {
  if (!hostAvailable()) return;
  try {
    await host.call("auth.pendingAuthorize", { clear: true });
  } catch {
  }
}

export type NativeSignInProvider = "google" | "apple" | "facebook";

export interface NativeSignInResult {
  provider: NativeSignInProvider;
  serverAuthCode?: string;
  idToken?: string;
  identityToken?: string;
  authorizationCode?: string;
  accessToken?: string;
  expiresAt?: number;
  nonce?: string;
  authenticationToken?: string;
  fullName?: string;
  email?: string;
  scopes?: string[];
}

export async function nativeSignIn(request: {
  provider: NativeSignInProvider;
  nonce?: string;
  scopes?: string[];
}): Promise<NativeSignInResult | null> {
  if (!hostAvailable()) return null;
  try {
    const answer = await host.call<NativeSignInResult>("auth.nativeSignIn", request);
    if (!answer || typeof answer !== "object") throw new AuthError("unknown", "the host returned no native sign-in result");
    return answer;
  } catch (error) {
    if (channelAbsent(error) || providerAbsent(error)) return null;
    throw error;
  }
}

function channelAbsent(error: unknown): boolean {
  const code = typeof error === "object" && error !== null ? (error as { code?: unknown }).code : undefined;
  if (code === "ERR_ACCESS_DENIED" || code === "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM") return true;
  if (code === "ERR_NSH_HOST_ERROR") {
    const message = error instanceof Error ? error.message : String(error);
    return message.includes("handles no");
  }
  return false;
}

function providerAbsent(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return message.includes("auth.nativeSignIn") && message.includes("unknown provider");
}
