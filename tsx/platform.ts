import { NativeAuth } from "nsh-auth/native";
import { AuthError, type AuthErrorCode } from "./errors";

export interface NativeCredential {
  idToken: string;
  authorizationCode?: string | null;
  name?: string | null;
  email?: string | null;
}

export interface Platform {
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

export function nativePlatform(): Platform {
  let instance: NativeAuth | null = null;
  const native = (): NativeAuth => (instance ??= new NativeAuth());
  const settle = async <T>(work: () => Promise<T>): Promise<T> => {
    try {
      return await work();
    } catch (cause) {
      throw platformError(cause);
    }
  };
  return {
    name: () => native().platform(),
    hasNativeSignIn: (provider) => native().hasNativeSignIn(provider),
    prepare: (redirectUri, ephemeral) => {
      try {
        return native().prepare(redirectUri, ephemeral);
      } catch (cause) {
        throw platformError(cause);
      }
    },
    open: (url, state, timeoutMs) => settle(() => native().open(url, state, timeoutMs)),
    cancel: () => instance?.cancel(),
    signInNative: (provider, nonce, audience) => settle(() => native().signInNative(provider, nonce, audience)),
    signOutNative: (provider) => settle(() => native().signOutNative(provider)),
    storeAvailable: () => settle(() => native().storeAvailable()),
    storeLoad: (key) => settle(() => native().storeLoad(key)),
    storeSave: (key, value) => settle(() => native().storeSave(key, value)),
    storeClear: (key) => settle(() => native().storeClear(key)),
  };
}
