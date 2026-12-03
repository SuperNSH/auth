import { openUrl, signal, untracked, UrlScheme } from "nsh";
import { buildAuthorizeUrl } from "./authorize";
import { parseCallback } from "./callback";
import { AuthError } from "./errors";
import {
  clearPendingAuthorize,
  hostAuthorize,
  hostAvailable,
  HostStore,
  loadPendingAuthorize,
  nativeSignIn,
  type NativeSignInProvider,
  type NativeSignInResult,
  type PendingAuthorize,
} from "./host";
import { verifyIdToken } from "./jwks";
import { codeChallengeS256, createCodeVerifier, createNonce, createState, sha256Hex } from "./pkce";
import { DEFAULT_MOCK_BASE_URL, providerConfig, type ProviderConfig, type ProviderId } from "./providers";
import { MemoryStore } from "./store";
import { sessionExpired, type Auth, type AuthConfig, type AuthStatus, type Session, type SessionStore, type UserInfo } from "./types";
import { exchangeCode, refreshTokens, revokeToken } from "./tokens";
import { fetchUserInfo, mapUserInfo } from "./userinfo";

const SESSION_KEY = "nsh-auth:session";

const NATIVE_SIGN_IN_PROVIDERS: ReadonlySet<string> = new Set(["google", "apple", "facebook"]);

interface Pending {
  provider: ProviderId;
  state: string;
  nonce?: string;
  verifier?: string;
  scopes: string;
  resolve: () => void;
  reject: (error: AuthError) => void;
}

export function createAuth(config: AuthConfig): Auth {
  const clock = config.clock ?? { nowMs: () => Date.now() };
  const mockBaseUrl = config.mockBaseUrl ?? DEFAULT_MOCK_BASE_URL;
  const mode = config.storage ?? "auto";
  const store: SessionStore =
    mode === "memory"
      ? new MemoryStore()
      : mode === "host"
        ? new HostStore(SESSION_KEY)
        : hostAvailable()
          ? new HostStore(SESSION_KEY)
          : new MemoryStore();

  const session = signal<Session | null>(null);
  const user = signal<UserInfo | null>(null);
  const status = signal<AuthStatus>("idle");
  const error = signal<AuthError | null>(null);

  let pending: Pending | null = null;
  let refreshing: Promise<void> | null = null;
  let stopLinkListener: (() => void) | null = null;
  let generation = 0;

  void (async () => {
    try {
      const stored = await store.load();
      if (stored && !sessionExpired(stored, clock.nowMs())) {
        session.set(stored);
        status.set("authenticated");
      } else if (stored) {
        await store.clear();
      }
    } catch {
    }
    await resumeParkedAuthorize();
  })();

  function redirectScheme(): string {
    return config.redirectUri.slice(0, config.redirectUri.indexOf("://"));
  }

  function beginSignIn(): { restoreStatus: AuthStatus; restoreError: AuthError | null } {
    const restoreStatus = status();
    const restoreError = error();
    error.set(null);
    status.set("authorizing");
    const previous = pending;
    pending = null;
    stopLinkListener?.();
    generation += 1;
    previous?.reject(new AuthError("unknown", "superseded by a new sign-in"));
    return { restoreStatus, restoreError };
  }

  async function signIn(provider: ProviderId): Promise<void> {
    const restore = beginSignIn();
    const epoch = generation;
    if (hostAvailable() && NATIVE_SIGN_IN_PROVIDERS.has(provider)) {
      const outcome = await runNativeSignIn(provider as NativeSignInProvider, restore);
      if (outcome === "done") return;
      if (generation !== epoch) return;
    }
    return browserSignIn(provider);
  }

  async function browserSignIn(provider: ProviderId): Promise<void> {
    const providerInfo = providerConfig(provider, mockBaseUrl);
    const verifier = createCodeVerifier();
    const state = createState();
    const nonce = createNonce();
    const scopes = config.scopes?.[provider] ?? providerInfo.defaultScopes;
    const url = buildAuthorizeUrl({
      provider: providerInfo,
      clientId: config.clientId,
      redirectUri: config.redirectUri,
      scopes,
      codeChallenge: providerInfo.usePkce ? await codeChallengeS256(verifier) : undefined,
      state,
      nonce: providerInfo.wantsNonce ? nonce : undefined,
    });
    config.onAuthorizeUrl?.(url);
    return new Promise<void>((resolve, reject) => {
      pending = { provider, state, nonce, verifier, scopes: scopes.join(" "), resolve, reject };
      void launch(url);
    });
  }

  async function signInNative(provider: ProviderId, options?: { audience?: string }): Promise<void> {
    if (!NATIVE_SIGN_IN_PROVIDERS.has(provider)) {
      throw new AuthError("unknown", `native sign-in serves google, apple and facebook, not ${provider}`);
    }
    const restore = beginSignIn();
    const outcome = await runNativeSignIn(provider as NativeSignInProvider, restore, options?.audience);
    if (outcome === "absent") {
      const authError = new AuthError("no_launcher", `this host has no native sign-in channel for ${provider}`);
      status.set("error");
      error.set(authError);
      throw authError;
    }
  }

  type NativeOutcome = "absent" | "done";

  async function runNativeSignIn(
    provider: NativeSignInProvider,
    restore: { restoreStatus: AuthStatus; restoreError: AuthError | null },
    audience?: string,
  ): Promise<NativeOutcome> {
    const epoch = generation;
    const rawNonce = createNonce();
    let result: NativeSignInResult;
    try {
      const answered = await nativeSignIn({ provider, nonce: rawNonce });
      if (!answered) return "absent";
      result = answered;
    } catch (cause) {
      if (generation !== epoch) throw toAuthError(cause);
      if (nativeCancelled(cause)) {
        status.set(restore.restoreStatus);
        error.set(restore.restoreError);
        throw new AuthError("access_denied", "the native sign-in was cancelled");
      }
      const authError = toAuthError(cause);
      status.set("error");
      error.set(authError);
      throw authError;
    }
    status.set("exchanging");
    try {
      await publishNativeSession(provider, result, rawNonce, audience, epoch);
      return "done";
    } catch (cause) {
      const authError = toAuthError(cause);
      if (generation !== epoch) throw authError;
      status.set("error");
      error.set(authError);
      throw authError;
    }
  }

  async function publishNativeSession(
    provider: NativeSignInProvider,
    result: NativeSignInResult,
    rawNonce: string,
    audience: string | undefined,
    epoch: number,
  ): Promise<void> {
    if (result.provider !== provider) {
      throw new AuthError("unknown", `the host answered with ${result.provider}, not ${provider}`);
    }
    if (result.nonce !== undefined && result.nonce !== rawNonce) {
      throw new AuthError("nonce_mismatch", "the native sign-in echoed a nonce the core did not send");
    }
    const providerInfo = providerConfig(provider, mockBaseUrl);
    const fallbackScope = providerInfo.defaultScopes.join(" ");
    let next: Session;
    let raw: Record<string, unknown>;
    if (provider === "google" && result.serverAuthCode) {
      const exchangeConfig: ProviderConfig = config.brokerUrl ? { ...providerInfo, needsBroker: true } : providerInfo;
      const response = await exchangeCode({
        config: exchangeConfig,
        clientId: config.clientId,
        redirectUri: config.redirectUri,
        code: result.serverAuthCode,
        brokerUrl: config.brokerUrl,
        nowMs: () => clock.nowMs(),
        fallbackScope,
      });
      let claims: Record<string, unknown> | null = null;
      if (response.idToken && providerInfo.jwksUrl) {
        claims = await verifyIdToken({
          idToken: response.idToken,
          jwksUrl: providerInfo.jwksUrl,
          issuer: providerInfo.issuer,
          audience: config.clientId,
          nowMs: () => clock.nowMs(),
        });
      }
      if (providerInfo.userinfoUrl) {
        raw = await fetchUserInfo(providerInfo.userinfoUrl, response.accessToken);
      } else if (claims) {
        raw = claims;
      } else {
        throw new AuthError("unknown", "neither userinfo nor id-token claims came back");
      }
      next = {
        provider,
        accessToken: response.accessToken,
        refreshToken: response.refreshToken,
        idToken: response.idToken,
        expiresAt: response.expiresAt,
        scope: response.scope,
      };
    } else if (provider === "google" && result.idToken) {
      const built = await idTokenSession(
        provider,
        providerInfo,
        result.idToken,
        { audience: audience ?? config.nativeAudiences?.google, audienceField: "nativeAudiences.google", nonceRule: "verbatim" },
        rawNonce,
        () => clock.nowMs(),
      );
      next = built.session;
      raw = built.claims;
    } else if (provider === "apple" && result.identityToken) {
      const built = await idTokenSession(
        provider,
        providerInfo,
        result.identityToken,
        { audience: audience ?? config.nativeAudiences?.apple, audienceField: "nativeAudiences.apple", nonceRule: "sha256" },
        rawNonce,
        () => clock.nowMs(),
      );
      next = { ...built.session, authorizationCode: result.authorizationCode };
      raw = built.claims;
    } else if (provider === "facebook" && result.accessToken) {
      next = {
        provider,
        accessToken: result.accessToken,
        expiresAt: typeof result.expiresAt === "number" ? result.expiresAt : 0,
        scope: fallbackScope,
      };
      if (!providerInfo.userinfoUrl) throw new AuthError("unknown", "facebook has no userinfo endpoint");
      raw = await fetchUserInfo(providerInfo.userinfoUrl, result.accessToken);
    } else {
      throw new AuthError("unknown", `the host returned no ${provider} credential the core can consume`);
    }
    if (generation !== epoch) throw new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
    await store.save(next);
    if (generation !== epoch) {
      try {
        await store.clear();
      } catch {
      }
      throw new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
    }
    session.set(next);
    user.set(mapUserInfo(provider, raw));
    status.set("authenticated");
    error.set(null);
  }

  async function launch(url: string): Promise<void> {
    const waiting = pending;
    if (!waiting) return;
    try {
      if (hostAvailable()) {
        const callbackUrl = await hostAuthorize(url, redirectScheme(), {
          verifier: waiting.verifier,
          state: waiting.state,
          provider: waiting.provider,
        });
        if (pending !== waiting) return;
        await deliverRedirect(callbackUrl);
        return;
      }
      stopLinkListener?.();
      let live = true;
      const unsubscribe = UrlScheme.on("open", ({ url: link }) => {
        if (pending !== waiting || !isRedirectLink(link, config.redirectUri)) return;
        stopLinkListener?.();
        void deliverRedirect(link).catch(() => {});
      });
      stopLinkListener = () => {
        if (!live) return;
        live = false;
        unsubscribe();
      };
      const result = await openUrl(url);
      if (!result.opened) {
        throw new AuthError("no_launcher", `nothing opens ${redirectScheme()} URLs, so no browser can launch`);
      }
    } catch (cause) {
      stopLinkListener?.();
      const authError = toAuthError(cause);
      if (pending === waiting) {
        pending = null;
        status.set("error");
        error.set(authError);
        waiting.reject(authError);
      }
    }
  }

  async function deliverRedirect(callbackUrl: string): Promise<void> {
    const waiting = pending;
    const epoch = generation;
    try {
      const callback = parseCallback(callbackUrl);
      if (waiting && callback.state !== waiting.state) {
        throw new AuthError("state_mismatch", "the callback carries no state, or its state does not match the one sent");
      }
      if (callback.error) throw callbackError(callback.error, callback.errorDescription);
      if (!waiting) throw new AuthError("unknown", "no sign-in is waiting for a redirect");
      if (!callback.code) throw new AuthError("unknown", "the callback carries no code");
      status.set("exchanging");
      const providerInfo = providerConfig(waiting.provider, mockBaseUrl);
      const response = await exchangeCode({
        config: providerInfo,
        clientId: config.clientId,
        redirectUri: config.redirectUri,
        code: callback.code,
        codeVerifier: waiting.verifier,
        brokerUrl: config.brokerUrl,
        nowMs: () => clock.nowMs(),
        fallbackScope: waiting.scopes,
      });
      let claims: Record<string, unknown> | null = null;
      if (response.idToken && providerInfo.jwksUrl) {
        claims = await verifyIdToken({
          idToken: response.idToken,
          jwksUrl: providerInfo.jwksUrl,
          issuer: providerInfo.issuer,
          audience: config.clientId,
          expectedNonce: providerInfo.wantsNonce ? waiting.nonce : undefined,
          nowMs: () => clock.nowMs(),
        });
      }
      const raw = providerInfo.userinfoUrl ? await fetchUserInfo(providerInfo.userinfoUrl, response.accessToken) : claims;
      if (!raw) throw new AuthError("unknown", "neither userinfo nor id-token claims came back");
      if (generation !== epoch) {
        throw new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
      }
      const next: Session = {
        provider: waiting.provider,
        accessToken: response.accessToken,
        refreshToken: response.refreshToken,
        idToken: response.idToken,
        expiresAt: response.expiresAt,
        scope: response.scope,
      };
      await store.save(next);
      if (generation !== epoch) {
        try {
          await store.clear();
        } catch {
        }
        throw new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
      }
      session.set(next);
      user.set(mapUserInfo(waiting.provider, raw));
      status.set("authenticated");
      error.set(null);
      pending = null;
      waiting.resolve();
    } catch (cause) {
      const authError = toAuthError(cause);
      if (generation !== epoch) {
        if (waiting) waiting.reject(authError);
        else throw authError;
        return;
      }
      pending = null;
      status.set("error");
      error.set(authError);
      if (waiting) waiting.reject(authError);
      else throw authError;
    }
  }

  async function resumeParkedAuthorize(): Promise<void> {
    const record = await loadPendingAuthorize();
    if (!record || pending) return;
    const waiting = pendingFromRecord(record);
    if (record.callbackUrl && waiting) {
      pending = waiting;
      const epoch = generation;
      try {
        await deliverRedirect(record.callbackUrl);
      } catch {
      }
      if (generation === epoch || !pending) await clearPendingAuthorize();
      return;
    }
    if (!waiting) await clearPendingAuthorize();
    error.set(new AuthError("interrupted", "a previous sign-in did not finish; start it again"));
    if (!session()) status.set("error");
  }

  function pendingFromRecord(record: PendingAuthorize): Pending | null {
    if (!record.url || !record.state || !record.provider) return null;
    let url: URL;
    try {
      url = new URL(record.url);
    } catch {
      return null;
    }
    const provider = record.provider as ProviderId;
    const providerInfo: ProviderConfig | undefined = providerConfig(provider, mockBaseUrl);
    if (!providerInfo || providerInfo.id !== provider) return null;
    if (url.searchParams.get("state") !== record.state) return null;
    if (providerInfo.wantsNonce && !url.searchParams.get("nonce")) return null;
    if (providerInfo.usePkce && !record.verifier) return null;
    const scope = url.searchParams.get("scope");
    return {
      provider,
      state: record.state,
      nonce: url.searchParams.get("nonce") ?? undefined,
      verifier: record.verifier,
      scopes: scope && scope.trim() ? scope : providerInfo.defaultScopes.join(" "),
      resolve: () => {},
      reject: () => {},
    };
  }

  async function doRefresh(): Promise<void> {
    const epoch = generation;
    const current = session();
    if (!current?.refreshToken) {
      const authError = new AuthError("invalid_grant", "no refresh token to refresh with");
      status.set("error");
      error.set(authError);
      throw authError;
    }
    status.set("refreshing");
    error.set(null);
    try {
      const providerInfo = providerConfig(current.provider, mockBaseUrl);
      const response = await refreshTokens({
        config: providerInfo,
        clientId: config.clientId,
        refreshToken: current.refreshToken,
        brokerUrl: config.brokerUrl,
        nowMs: () => clock.nowMs(),
        fallbackScope: current.scope,
      });
      if (generation !== epoch) {
        throw new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
      }
      const next: Session = {
        ...current,
        accessToken: response.accessToken,
        refreshToken: response.refreshToken ?? current.refreshToken,
        idToken: response.idToken ?? current.idToken,
        expiresAt: response.expiresAt,
        scope: response.scope,
      };
      await store.save(next);
      if (generation !== epoch) {
        try {
          await store.clear();
        } catch {
        }
        throw new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
      }
      session.set(next);
      status.set("authenticated");
    } catch (cause) {
      const authError = toAuthError(cause);
      if (generation !== epoch) {
        throw authError;
      }
      status.set("error");
      error.set(authError);
      if (authError.code === "invalid_grant" || authError.code === "expired_code") {
        session.set(null);
        user.set(null);
        try {
          await store.clear();
        } catch {
        }
      }
      throw authError;
    }
  }

  async function signOut(): Promise<void> {
    generation += 1;
    const current = session();
    const waiting = pending;
    pending = null;
    waiting?.reject(new AuthError("unknown", "sign-out cancelled the sign-in"));
    if (current) {
      try {
        await revokeToken({
          config: providerConfig(current.provider, mockBaseUrl),
          brokerUrl: config.brokerUrl,
          token: current.refreshToken ?? current.accessToken,
        });
      } catch {
      }
    }
    try {
      await store.clear();
    } catch (cause) {
      const authError = toAuthError(cause);
      status.set("error");
      error.set(authError);
      throw authError;
    }
    session.set(null);
    user.set(null);
    status.set("idle");
    error.set(null);
  }

  return {
    session,
    user,
    status,
    error,
    signIn: (provider: ProviderId): Promise<void> => untracked(() => signIn(provider)),
    signInNative: (provider: NativeSignInProvider, options?: { audience?: string }): Promise<void> =>
      untracked(() => signInNative(provider, options)),
    handleRedirect: (url: string): Promise<void> => untracked(() => deliverRedirect(url)),
    refresh: (): Promise<void> =>
      untracked(() => {
        refreshing ??= doRefresh().finally(() => {
          refreshing = null;
        });
        return refreshing;
      }),
    signOut: (): Promise<void> => untracked(() => signOut()),
  };
}

function isRedirectLink(link: string, redirectUri: string): boolean {
  const bare = (value: string) => value.split(/[?#]/)[0]!.replace(/\/+$/, "").toLowerCase();
  return bare(link) === bare(redirectUri);
}

function callbackError(error: string, description: string | null): AuthError {
  if (error === "access_denied") return new AuthError("access_denied", description ?? "the user denied the request");
  if (error === "expired_token" || error === "expired_code" || error === "authorization_expired") {
    return new AuthError("expired_code", description ?? error);
  }
  return new AuthError("unknown", description ?? error);
}

async function idTokenSession(
  provider: ProviderId,
  providerInfo: ProviderConfig,
  idToken: string,
  checks: { audience?: string; audienceField: string; nonceRule: "verbatim" | "sha256" },
  rawNonce: string,
  nowMs: () => number,
): Promise<{ session: Session; claims: Record<string, unknown> }> {
  if (!checks.audience) {
    throw new AuthError("unknown", `native ${provider} sign-in needs ${checks.audienceField} in the config: the id token is issued for it, not clientId`);
  }
  if (!providerInfo.jwksUrl) throw new AuthError("unknown", `${provider} has no JWKS to verify the id token against`);
  const claims = await verifyIdToken({
    idToken,
    jwksUrl: providerInfo.jwksUrl,
    issuer: providerInfo.issuer,
    audience: checks.audience,
    expectedNonce: checks.nonceRule === "verbatim" ? rawNonce : await sha256Hex(rawNonce),
    nowMs,
  });
  const exp = typeof claims.exp === "number" ? claims.exp : null;
  if (exp === null) throw new AuthError("unknown", "the id token has no exp to expire the session by");
  return {
    session: {
      provider,
      accessToken: idToken,
      idToken,
      expiresAt: exp * 1000,
      scope: providerInfo.defaultScopes.join(" "),
    },
    claims,
  };
}

function nativeCancelled(cause: unknown): boolean {
  const message = cause instanceof Error ? cause.message : String(cause);
  return message === "cancelled" || message.startsWith("cancelled");
}

function toAuthError(cause: unknown): AuthError {
  return cause instanceof AuthError ? cause : new AuthError("unknown", cause instanceof Error ? cause.message : String(cause));
}
