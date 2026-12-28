import type { NativeAuth } from "nsh-auth/native";
import { AuthError, type AuthErrorCode } from "./errors";

export interface NativeCredential {
  idToken: string;
  authorizationCode?: string | null;
  name?: string | null;
  email?: string | null;
}

export interface Platform {
  load?(): Promise<void>;
  name(): string;
  hasNativeSignIn(provider: string): boolean;
  prepare(redirectUri: string, ephemeral: boolean): string;
  open(url: string, state: string, timeoutMs: number): Promise<string>;
  cancel(): void;
  signInNative(provider: string, nonce: string, audience?: string): Promise<NativeCredential | null>;
  signOutNative(provider: string): Promise<void>;
  storeAvailable(): Promise<boolean>;
  storeLoad(key: string): Promise<string | null>;
  storeSave(key: string, value: string): Promise<void>;
  storeClear(key: string): Promise<void>;
}

const CODES: ReadonlySet<string> = new Set([
  "access_denied",
  "state_mismatch",
  "nonce_mismatch",
  "expired_code",
  "invalid_grant",
  "network",
  "server_error",
  "broker_error",
  "store_error",
  "no_launcher",
  "timeout",
]);

export function platformError(cause: unknown): AuthError {
  if (cause instanceof AuthError) return cause;
  const code = typeof cause === "object" && cause !== null ? (cause as { code?: unknown }).code : undefined;
  const message = cause instanceof Error ? cause.message : String(cause);
  return new AuthError(typeof code === "string" && CODES.has(code) ? (code as AuthErrorCode) : "unknown", message);
}

export type NativeImport = () => Promise<{ NativeAuth: new () => NativeAuth }>;

export function nativePlatform(importNative: NativeImport = () => import("nsh-auth/native")): Platform {
  let instance: NativeAuth | null = null;
  let loading: Promise<NativeAuth | null> | null = null;
  const memory = new Map<string, string>();
  const load = (): Promise<NativeAuth | null> =>
    (loading ??= importNative().then(
      ({ NativeAuth }) => (instance = new NativeAuth()),
      () => null,
    ));
  const settle = async <T>(work: (native: NativeAuth) => Promise<T>, without: () => T): Promise<T> => {
    try {
      const native = instance ?? (await load());
      return native ? await work(native) : without();
    } catch (cause) {
      throw platformError(cause);
    }
  };
  const noSheet = (): never => {
    throw new AuthError("no_launcher", "there is no system sign-in here");
  };
  return {
    load: async () => {
      await load();
    },
    name: () => instance?.platform() ?? "",
    hasNativeSignIn: (provider) => instance?.hasNativeSignIn(provider) ?? false,
    prepare: (redirectUri, ephemeral) => {
      if (!instance) return noSheet();
      try {
        return instance.prepare(redirectUri, ephemeral);
      } catch (cause) {
        throw platformError(cause);
      }
    },
    open: (url, state, timeoutMs) => settle((native) => native.open(url, state, timeoutMs), noSheet),
    cancel: () => instance?.cancel(),
    signInNative: (provider, nonce, audience) =>
      settle<NativeCredential | null>(
        (native) => native.signInNative(provider, nonce, audience),
        () => null,
      ),
    signOutNative: (provider) =>
      settle(
        (native) => native.signOutNative(provider),
        () => {},
      ),
    storeAvailable: () =>
      settle(
        (native) => native.storeAvailable(),
        () => false,
      ),
    storeLoad: (key) =>
      settle(
        (native) => native.storeLoad(key),
        () => memory.get(key) ?? null,
      ),
    storeSave: (key, value) =>
      settle(
        (native) => native.storeSave(key, value),
        () => void memory.set(key, value),
      ),
    storeClear: (key) =>
      settle(
        (native) => native.storeClear(key),
        () => void memory.delete(key),
      ),
  };
}
