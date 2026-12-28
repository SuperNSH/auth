import { openUrl, signal, untracked, UrlScheme } from "nsh";
import { buildAuthorizeUrl } from "./authorize";
import { parseCallback, type CallbackResult } from "./callback";
import { discoverOidc } from "./discovery";
import { AuthError } from "./errors";
import {
  clearPendingAuthorize,
  hostAuthorize,
  hostAvailable,
  hostCancelled,
  hostSignOutNative,
  HostStore,
  hostStoreAnswers,
  loadPendingAuthorize,
  nativeSignIn,
  type NativeSignInProvider,
  type NativeSignInResult,
  type PendingAuthorize,
} from "./host";
import { decodeJwt, verifyIdToken } from "./jwks";
import { codeChallengeS256, createCodeVerifier, createNonce, createState, sha256Hex } from "./pkce";
import { nativePlatform, platformError, type Platform } from "./platform";
import { DEFAULT_MOCK_BASE_URL, providerConfig, type ProviderConfig, type ProviderId } from "./providers";
import { LazyStore, MemoryStore, NativeStore } from "./store";
import { sessionExpired, type Auth, type AuthConfig, type AuthStatus, type Session, type SessionStore, type UserInfo } from "./types";
import { exchangeCode, refreshTokens, revokeToken } from "./tokens";
import { fetchPrimaryEmail, fetchUserInfo, mapUserInfo } from "./userinfo";

const SESSION_KEY = "nsh-auth:session";
const DEFAULT_TIMEOUT_MS = 600_000;
const FACEBOOK_LIMITED_JWKS = "https://limited.facebook.com/.well-known/oauth/openid/jwks/";

const NATIVE_SIGN_IN_PROVIDERS: ReadonlySet<string> = new Set(["google", "apple", "facebook"]);
const SYSTEM_SHEETS: ReadonlySet<string> = new Set(["ios", "macos", "android", "web"]);

type StoredSession = Session & { user?: UserInfo };

interface Settings {
  clientId: string;
  redirectUri: string;
  returnUri?: string;
  brokerUrl?: string;
  ownBroker: boolean;
}

interface Pending {
  provider: ProviderId;
  state: string;
  nonce?: string;
  verifier?: string;
  scopes: string;
  redirectUri: string;
  target: string;
  relayed: boolean;
}

interface Attempt {
  restoreStatus: AuthStatus;
  restoreError: AuthError | null;
  pending: Pending | null;
  consumed: boolean;
  done: boolean;
  cleanup: (() => void)[];
  resolve: () => void;
  reject: (error: AuthError) => void;
}

export function createAuth(config: AuthConfig): Auth {
  const clock = config.clock ?? { nowMs: () => Date.now() };
  const mockBaseUrl = config.mockBaseUrl ?? DEFAULT_MOCK_BASE_URL;
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const platform: Platform = config.platform ?? nativePlatform();
  const mode = config.storage ?? "auto";
  const store: SessionStore =
    mode === "memory"
      ? new MemoryStore()
      : mode === "host"
        ? new HostStore(SESSION_KEY)
        : mode === "native"
          ? new NativeStore(platform, SESSION_KEY)
          : new LazyStore(pickStore);

  const session = signal<Session | null>(null);
  const user = signal<UserInfo | null>(null);
  const status = signal<AuthStatus>("idle");
  const error = signal<AuthError | null>(null);

  let attempt: Attempt | null = null;
  let refreshing: Promise<void> | null = null;
  let generation = 0;
  let sessionGeneration = 0;
  let signOuts = 0;
  let discovered: Promise<ProviderConfig> | null = null;

  void (async () => {
    await restore();
    await resumeParkedAuthorize();
  })();

  async function pickStore(): Promise<SessionStore> {
    if (hostAvailable() && (await hostStoreAnswers(SESSION_KEY))) return new HostStore(SESSION_KEY);
    try {
      if (await platform.storeAvailable()) return new NativeStore(platform, SESSION_KEY);
    } catch {
    }
    return new MemoryStore();
  }

  function settingsFor(provider: ProviderId): Settings {
    const own = config.providers?.[provider];
    return {
      clientId: own?.clientId ?? config.clientId,
      redirectUri: own?.redirectUri ?? config.redirectUri,
      returnUri: own?.returnUri ?? config.returnUri,
      brokerUrl: own?.brokerUrl ?? config.brokerUrl,
      ownBroker: own?.brokerUrl !== undefined,
    };
  }

  function providerInfo(provider: ProviderId): ProviderConfig | Promise<ProviderConfig> {
    if (provider === "oidc" && config.oidc) {
      discovered ??= discoverOidc(config.oidc.issuer).catch((cause: unknown) => {
        discovered = null;
        throw cause;
      });
      return discovered;
    }
    return providerConfig(provider, mockBaseUrl);
  }

  function throughBroker(info: ProviderConfig, settings: Settings): ProviderConfig {
    const relayed = settings.returnUri !== undefined;
    const configured = settings.brokerUrl !== undefined && (settings.ownBroker || relayed);
    return configured ? { ...info, needsBroker: true } : info;
  }

  function close(closing: Attempt): void {
    closing.done = true;
    for (const release of closing.cleanup.splice(0)) release();
  }

  function fail(failed: Attempt, cause: AuthError, restorePrevious = false): void {
    if (failed.done) return;
    if (attempt !== failed) {
      failed.reject(cause);
      return;
    }
    attempt = null;
    if (restorePrevious) {
      status.set(failed.restoreStatus);
      error.set(failed.restoreError);
    } else {
      status.set("error");
      error.set(cause);
    }
    failed.reject(cause);
  }

  function start(run: (current: Attempt) => Promise<void>): Promise<void> {
    const previous = attempt;
    const restoreStatus = previous ? previous.restoreStatus : status() === "refreshing" ? "authenticated" : status();
    const restoreError = previous ? previous.restoreError : error();
    generation += 1;
    let current!: Attempt;
    const promise = new Promise<void>((resolve, reject) => {
      current = {
        restoreStatus,
        restoreError,
        pending: null,
        consumed: false,
        done: false,
        cleanup: [],
        resolve: () => {
          close(current);
          resolve();
        },
        reject: (cause) => {
          close(current);
          reject(cause);
        },
      };
    });
    attempt = current;
    error.set(null);
    status.set("authorizing");
    if (previous) {
      platform.cancel();
      previous.reject(new AuthError("unknown", "superseded by a new sign-in"));
    }
    const timer = setTimeout(() => {
      if (attempt !== current) return;
      platform.cancel();
      fail(current, new AuthError("timeout", "the sign-in was not finished in time"));
    }, timeoutMs);
    current.cleanup.push(() => clearTimeout(timer));
    run(current).catch((cause: unknown) => fail(current, platformError(cause)));
    return promise;
  }

  async function signIn(provider: ProviderId): Promise<void> {
    return start(async (current) => {
      if (NATIVE_SIGN_IN_PROVIDERS.has(provider)) {
        if (await nativeLeg(current, provider as NativeSignInProvider)) return;
        if (current.done) return;
      }
      await browserLeg(current, provider);
    });
  }

  async function signInNative(provider: ProviderId, options?: { audience?: string }): Promise<void> {
    if (!NATIVE_SIGN_IN_PROVIDERS.has(provider)) {
      throw new AuthError("unknown", `native sign-in serves google, apple and facebook, not ${provider}`);
    }
    return start(async (current) => {
      if (await nativeLeg(current, provider as NativeSignInProvider, options?.audience)) return;
      if (current.done) return;
      fail(current, new AuthError("no_launcher", `there is no native sign-in here for ${provider}`));
    });
  }

  async function nativeLeg(current: Attempt, provider: NativeSignInProvider, audience?: string): Promise<boolean> {
    const rawNonce = createNonce();
    let result: NativeSignInResult | null = null;
    try {
      if (hostAvailable()) {
        const scopes = config.scopes?.[provider];
        result = await nativeSignIn({ provider, nonce: rawNonce, ...(scopes ? { scopes } : {}) });
      }
      if (!result && !current.done) {
        await platform.load?.();
        if (!current.done) result = await platformSignIn(provider, rawNonce, audience);
      }
    } catch (cause) {
      const failure = platformError(cause);
      if (failure.code === "access_denied" || hostCancelled(cause)) {
        fail(current, new AuthError("access_denied", "the native sign-in was cancelled"), true);
      } else {
        fail(current, failure);
      }
      return true;
    }
    if (!result) return false;
    if (current.done) return true;
    status.set("exchanging");
    const epoch = generation;
    try {
      await publishNativeSession(provider, result, rawNonce, audience, epoch);
      if (attempt === current) attempt = null;
      current.resolve();
    } catch (cause) {
      fail(current, platformError(cause));
    }
    return true;
  }

  async function platformSignIn(
    provider: NativeSignInProvider,
    rawNonce: string,
    audience: string | undefined,
  ): Promise<NativeSignInResult | null> {
    if (provider === "facebook" || !platform.hasNativeSignIn(provider)) return null;
    const expected = audience ?? config.nativeAudiences?.[provider];
    if (!expected) return null;
    const credential = await platform.signInNative(provider, rawNonce, expected);
    if (!credential) return null;
    return {
      provider,
      ...(provider === "apple" ? { identityToken: credential.idToken } : { idToken: credential.idToken }),
      authorizationCode: credential.authorizationCode ?? undefined,
      fullName: credential.name ?? undefined,
      email: credential.email ?? undefined,
    };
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
    const settings = settingsFor(provider);
    const catalog = providerConfig(provider, mockBaseUrl);
    const fallbackScope = result.scopes?.join(" ") || catalog.defaultScopes.join(" ");
    const nowMs = () => clock.nowMs();
    const googleAudience = audience ?? config.nativeAudiences?.google;
    const exchangesCode =
      provider === "google" &&
      !!result.serverAuthCode &&
      (!result.idToken || !googleAudience || settings.brokerUrl !== undefined);
    let next: Session;
    let info: UserInfo;
    if (exchangesCode) {
      const exchangeConfig = settings.brokerUrl ? { ...catalog, needsBroker: true } : catalog;
      const response = await exchangeCode({
        config: exchangeConfig,
        clientId: settings.clientId,
        redirectUri: settings.redirectUri,
        code: result.serverAuthCode as string,
        brokerUrl: settings.brokerUrl,
        nowMs,
        fallbackScope,
      });
      let claims: Record<string, unknown> | null = null;
      if (response.idToken && catalog.jwksUrl) {
        claims = await verifyIdToken({
          idToken: response.idToken,
          jwksUrl: catalog.jwksUrl,
          issuer: catalog.issuer,
          audience: settings.clientId,
          nowMs,
        });
      }
      let raw: Record<string, unknown>;
      if (catalog.userinfoUrl) {
        raw = await fetchUserInfo(catalog.userinfoUrl, response.accessToken);
      } else if (claims) {
        raw = claims;
      } else {
        throw new AuthError("unknown", "neither userinfo nor id-token claims came back");
      }
      next = { provider, ...response };
      info = mapUserInfo(provider, raw);
    } else if (provider === "google" && result.idToken) {
      const built = await idTokenSession(
        provider,
        catalog,
        result.idToken,
        { audience: googleAudience, audienceField: "nativeAudiences.google", nonceRule: "verbatim" },
        rawNonce,
        nowMs,
      );
      next = { ...built.session, scope: fallbackScope };
      info = mapUserInfo(provider, built.claims);
    } else if (provider === "apple" && result.identityToken) {
      const built = await idTokenSession(
        provider,
        catalog,
        result.identityToken,
        { audience: audience ?? config.nativeAudiences?.apple, audienceField: "nativeAudiences.apple", nonceRule: "sha256" },
        rawNonce,
        nowMs,
      );
      next = { ...built.session, scope: fallbackScope, authorizationCode: result.authorizationCode };
      info = mapUserInfo(provider, built.claims);
      info.name ??= result.fullName;
      info.email ??= result.email;
    } else if (provider === "facebook" && result.accessToken) {
      next = {
        provider,
        accessToken: result.accessToken,
        expiresAt: typeof result.expiresAt === "number" ? result.expiresAt : 0,
        scope: fallbackScope,
      };
      if (!catalog.userinfoUrl) throw new AuthError("unknown", "facebook has no userinfo endpoint");
      info = mapUserInfo(provider, await fetchUserInfo(catalog.userinfoUrl, result.accessToken));
    } else if (provider === "facebook" && result.authenticationToken) {
      const built = await idTokenSession(
        provider,
        { ...catalog, jwksUrl: FACEBOOK_LIMITED_JWKS },
        result.authenticationToken,
        {
          audience: audience ?? config.nativeAudiences?.facebook ?? settings.clientId,
          audienceField: "nativeAudiences.facebook",
          nonceRule: "verbatim",
        },
        rawNonce,
        nowMs,
      );
      next = { ...built.session, scope: fallbackScope };
      info = mapUserInfo(provider, built.claims);
    } else {
      throw new AuthError("unknown", `the host returned no ${provider} credential the core can consume`);
    }
    await adopt(next, info, epoch);
  }

  function superseded(): AuthError {
    return new AuthError("unknown", "cancelled by a sign-out or a newer sign-in");
  }

  async function adopt(next: Session, info: UserInfo, epoch: number): Promise<void> {
    if (generation !== epoch) throw superseded();
    const known = user();
    if (known && known.id === info.id && session()?.provider === next.provider) {
      info.name ??= known.name;
      info.email ??= known.email;
    }
    const stored: StoredSession = { ...next, user: info };
    sessionGeneration += 1;
    await store.save(stored);
    if (generation !== epoch) {
      try {
        await store.clear();
      } catch {
      }
      throw superseded();
    }
    session.set(next);
    user.set(info);
    status.set("authenticated");
    error.set(null);
  }

  async function browserLeg(current: Attempt, provider: ProviderId): Promise<void> {
    const settings = settingsFor(provider);
    const known = providerInfo(provider);
    const info = known instanceof Promise ? await known : known;
    await platform.load?.();
    if (current.done) return;
    const relayed = settings.returnUri !== undefined;
    const target = settings.returnUri ?? settings.redirectUri;
    const native = platform.name();
    const loopback = native !== "" && isLoopback(target);
    const viaHost = !loopback && hostAvailable();
    const viaSheet = loopback || (!viaHost && SYSTEM_SHEETS.has(native));
    let redirectUri = settings.redirectUri;
    if (viaSheet) {
      const effective = platform.prepare(target, config.ephemeral ?? false);
      if (!relayed) redirectUri = effective;
    }
    const verifier = createCodeVerifier();
    const challenge = await codeChallengeS256(verifier);
    const state = relayed ? `${createState()}.${challenge}` : createState();
    const nonce = createNonce();
    const scopes = config.scopes?.[provider] ?? info.defaultScopes;
    const url = buildAuthorizeUrl({
      provider: info,
      clientId: settings.clientId,
      redirectUri,
      scopes,
      codeChallenge: info.usePkce ? challenge : undefined,
      state,
      nonce: info.wantsNonce ? nonce : undefined,
    });
    if (current.done) return;
    current.pending = { provider, state, nonce, verifier, scopes: scopes.join(" "), redirectUri, target, relayed };
    config.onAuthorizeUrl?.(url);
    if (viaSheet) return openSheet(current, url, state);
    if (viaHost) {
      let callbackUrl: string | null;
      try {
        callbackUrl = await hostAuthorize(url, schemeOf(target), { verifier, state, provider });
      } catch (cause) {
        const failure = platformError(cause);
        fail(current, failure, failure.code === "access_denied");
        return;
      }
      if (current.done) return;
      if (callbackUrl !== null) return finishWith(current, callbackUrl);
      if (SYSTEM_SHEETS.has(platform.name())) {
        platform.prepare(target, config.ephemeral ?? false);
        return openSheet(current, url, state);
      }
    }
    await openAndListen(current, url, target);
  }

  async function openSheet(current: Attempt, url: string, state: string): Promise<void> {
    let callbackUrl: string;
    try {
      callbackUrl = await platform.open(url, state, timeoutMs);
    } catch (cause) {
      const failure = platformError(cause);
      fail(current, failure, failure.code === "access_denied");
      return;
    }
    if (!current.done) await finishWith(current, callbackUrl);
  }

  async function finishWith(current: Attempt, callbackUrl: string): Promise<void> {
    try {
      await deliver(callbackUrl, current);
    } catch (cause) {
      fail(current, platformError(cause));
    }
  }

  async function openAndListen(current: Attempt, url: string, target: string): Promise<void> {
    const unsubscribe = UrlScheme.on("open", ({ url: link }) => {
      if (attempt !== current || !isRedirectLink(link, target)) return;
      void deliver(link, current).catch(() => {});
    });
    current.cleanup.push(unsubscribe);
    const result = await openUrl(url);
    if (!result.opened) {
      throw new AuthError("no_launcher", `nothing opens ${schemeOf(target)} URLs, so no browser can launch`);
    }
  }

  async function deliver(callbackUrl: string, waiting: Attempt | null): Promise<void> {
    if (waiting?.consumed) return;
    const pending = waiting?.pending ?? null;
    const callback = parseCallback(callbackUrl);
    if (pending && callback.state !== pending.state) {
      const mismatch = new AuthError("state_mismatch", "the callback carries no state, or its state does not match the one sent");
      status.set("error");
      error.set(mismatch);
      throw mismatch;
    }
    if (!waiting || !pending) {
      const failure = callback.error
        ? callbackError(callback.error, callback.errorDescription)
        : new AuthError("unknown", "no sign-in is waiting for a redirect");
      if (!session() && !waiting) {
        status.set("error");
        error.set(failure);
      }
      throw failure;
    }
    waiting.consumed = true;
    if (callback.error || !callback.code) {
      const failure = callback.error
        ? callbackError(callback.error, callback.errorDescription)
        : new AuthError("unknown", "the callback carries no code");
      fail(waiting, failure);
      throw failure;
    }
    const epoch = generation;
    status.set("exchanging");
    error.set(null);
    try {
      await redeem(pending, callback, epoch);
      if (attempt === waiting) attempt = null;
      waiting.resolve();
    } catch (cause) {
      const failure = platformError(cause);
      fail(waiting, failure);
      throw failure;
    }
  }

  async function redeem(pending: Pending, callback: CallbackResult, epoch: number): Promise<void> {
    const settings = settingsFor(pending.provider);
    const known = providerInfo(pending.provider);
    const info = known instanceof Promise ? await known : known;
    const response = await exchangeCode({
      config: throughBroker(info, settings),
      clientId: settings.clientId,
      redirectUri: pending.redirectUri,
      code: callback.code as string,
      codeVerifier: pending.verifier,
      relayed: pending.relayed,
      brokerUrl: settings.brokerUrl,
      nowMs: () => clock.nowMs(),
      fallbackScope: pending.scopes,
    });
    let claims: Record<string, unknown> | null = null;
    if (response.idToken && info.jwksUrl) {
      claims = await verifyIdToken({
        idToken: response.idToken,
        jwksUrl: info.jwksUrl,
        issuer: info.issuer,
        audience: settings.clientId,
        expectedNonce: info.wantsNonce ? pending.nonce : undefined,
        nowMs: () => clock.nowMs(),
      });
    }
    const raw = info.userinfoUrl ? await fetchUserInfo(info.userinfoUrl, response.accessToken) : claims;
    if (!raw) throw new AuthError("unknown", "neither userinfo nor id-token claims came back");
    const profile = mapUserInfo(pending.provider, raw);
    if (pending.provider === "github" && !profile.email && info.userinfoUrl) {
      profile.email = await fetchPrimaryEmail(`${info.userinfoUrl}/emails`, response.accessToken);
    }
    if (pending.provider === "apple" && callback.user) addApplePosted(profile, callback.user);
    await adopt({ provider: pending.provider, ...response }, profile, epoch);
  }

  async function restore(): Promise<void> {
    const epoch = sessionGeneration;
    let loaded: StoredSession | null;
    try {
      loaded = await store.load();
    } catch {
      return;
    }
    if (!loaded || sessionGeneration !== epoch) return;
    const { user: savedUser, ...stored } = loaded;
    const expired = sessionExpired(stored, clock.nowMs());
    if (expired && !stored.refreshToken && !identityOnly(stored)) {
      try {
        await store.clear();
      } catch {
      }
      return;
    }
    session.set(stored);
    user.set(savedUser ?? null);
    if (attempt) attempt.restoreStatus = "authenticated";
    else status.set("authenticated");
    if (expired && stored.refreshToken && !attempt) {
      try {
        await refresh();
      } catch {
      }
    }
    if (!savedUser) void recoverUser(epoch);
  }

  async function recoverUser(epoch: number): Promise<void> {
    const current = session();
    if (!current) return;
    try {
      const known = providerInfo(current.provider);
      const info = known instanceof Promise ? await known : known;
      let raw: Record<string, unknown> | null = null;
      if (info.userinfoUrl && !identityOnly(current)) raw = await fetchUserInfo(info.userinfoUrl, current.accessToken);
      else if (current.idToken) raw = decodeJwt(current.idToken).claims;
      if (!raw || sessionGeneration !== epoch || session() !== current) return;
      const profile = mapUserInfo(current.provider, raw);
      user.set(profile);
      const stored: StoredSession = { ...current, user: profile };
      await store.save(stored);
    } catch {
    }
  }

  async function resumeParkedAuthorize(): Promise<void> {
    const record = await loadPendingAuthorize();
    if (!record || attempt) return;
    const parked = await pendingFromRecord(record);
    if (attempt) return;
    const callbackUrl = record.callbackUrl;
    if (callbackUrl && parked) {
      const done = start(async (current) => {
        current.pending = parked;
        await finishWith(current, callbackUrl);
      });
      const epoch = generation;
      try {
        await done;
      } catch {
      }
      if (generation === epoch || !attempt) await clearPendingAuthorize();
      return;
    }
    if (!parked) await clearPendingAuthorize();
    error.set(new AuthError("interrupted", "a previous sign-in did not finish; start it again"));
    if (!session()) status.set("error");
  }

  async function pendingFromRecord(record: PendingAuthorize): Promise<Pending | null> {
    if (!record.url || !record.state || !record.provider) return null;
    const provider = record.provider as ProviderId;
    let url: URL;
    let info: ProviderConfig | undefined;
    try {
      url = new URL(record.url);
      info = await providerInfo(provider);
    } catch {
      return null;
    }
    if (!info || info.id !== provider) return null;
    if (url.searchParams.get("state") !== record.state) return null;
    if (info.wantsNonce && !url.searchParams.get("nonce")) return null;
    if (info.usePkce && !record.verifier) return null;
    const scope = url.searchParams.get("scope");
    const settings = settingsFor(provider);
    return {
      provider,
      state: record.state,
      nonce: url.searchParams.get("nonce") ?? undefined,
      verifier: record.verifier,
      scopes: scope && scope.trim() ? scope : info.defaultScopes.join(" "),
      redirectUri: settings.redirectUri,
      target: settings.returnUri ?? settings.redirectUri,
      relayed: settings.returnUri !== undefined,
    };
  }

  function refresh(): Promise<void> {
    refreshing ??= doRefresh().finally(() => {
      refreshing = null;
    });
    return refreshing;
  }

  async function doRefresh(): Promise<void> {
    const attempts = generation;
    const epoch = sessionGeneration;
    const signedOut = signOuts;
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
      const settings = settingsFor(current.provider);
      const known = providerInfo(current.provider);
      const info = known instanceof Promise ? await known : known;
      const response = await refreshTokens({
        config: throughBroker(info, settings),
        clientId: settings.clientId,
        refreshToken: current.refreshToken,
        brokerUrl: settings.brokerUrl,
        nowMs: () => clock.nowMs(),
        fallbackScope: current.scope,
      });
      if (sessionGeneration !== epoch) throw superseded();
      const next: Session = {
        ...current,
        accessToken: response.accessToken,
        refreshToken: response.refreshToken ?? current.refreshToken,
        idToken: response.idToken ?? current.idToken,
        expiresAt: response.expiresAt,
        scope: response.scope,
      };
      const stored: StoredSession = { ...next, user: user() ?? undefined };
      await store.save(stored);
      if (sessionGeneration !== epoch) {
        if (signOuts !== signedOut) {
          try {
            await store.clear();
          } catch {
          }
        }
        throw superseded();
      }
      session.set(next);
      if (!attempt && status() === "refreshing") status.set("authenticated");
    } catch (cause) {
      const authError = platformError(cause);
      if (generation !== attempts || sessionGeneration !== epoch) throw authError;
      status.set("error");
      error.set(authError);
      if (authError.code === "invalid_grant") {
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

  async function revoke(current: Session): Promise<void> {
    if (identityOnly(current)) return;
    const settings = settingsFor(current.provider);
    const known = providerInfo(current.provider);
    const info = known instanceof Promise ? await known : known;
    const useRefresh = !!current.refreshToken && current.provider !== "facebook" && current.provider !== "github";
    await revokeToken({
      config: throughBroker(info, settings),
      brokerUrl: settings.brokerUrl,
      clientId: settings.clientId,
      token: useRefresh ? (current.refreshToken as string) : current.accessToken,
      tokenTypeHint: useRefresh ? "refresh_token" : "access_token",
    });
  }

  async function signOutNative(provider: ProviderId): Promise<void> {
    if (!NATIVE_SIGN_IN_PROVIDERS.has(provider)) return;
    if (await hostSignOutNative(provider as NativeSignInProvider)) return;
    if (provider === "google") await platform.signOutNative(provider);
  }

  async function signOut(): Promise<void> {
    generation += 1;
    sessionGeneration += 1;
    signOuts += 1;
    const epoch = generation;
    const current = session();
    const waiting = attempt;
    attempt = null;
    if (waiting) {
      platform.cancel();
      waiting.reject(new AuthError("unknown", "sign-out cancelled the sign-in"));
    }
    const revocation = current ? revoke(current) : Promise.resolve();
    revocation.catch(() => {});
    try {
      await store.clear();
    } catch (cause) {
      const authError = platformError(cause);
      status.set("error");
      error.set(authError);
      throw authError;
    }
    session.set(null);
    user.set(null);
    status.set("idle");
    error.set(null);
    try {
      await revocation;
      if (current) await signOutNative(current.provider);
    } catch (cause) {
      const authError = platformError(cause);
      if (generation === epoch) {
        status.set("error");
        error.set(authError);
      }
      throw authError;
    }
  }

  function cancel(): void {
    const waiting = attempt;
    if (!waiting) return;
    platform.cancel();
    fail(waiting, new AuthError("access_denied", "the sign-in was cancelled"), true);
  }

  async function discover(provider: ProviderId): Promise<void> {
    await providerInfo(provider);
  }

  return {
    session,
    user,
    status,
    error,
    signIn: (provider: ProviderId): Promise<void> => untracked(() => signIn(provider)),
    signInNative: (provider: NativeSignInProvider, options?: { audience?: string }): Promise<void> =>
      untracked(() => signInNative(provider, options)),
    handleRedirect: (url: string): Promise<void> => untracked(() => deliver(url, attempt)),
    refresh: (): Promise<void> => untracked(() => refresh()),
    signOut: (): Promise<void> => untracked(() => signOut()),
    cancel: (): void => untracked(() => cancel()),
    resume: (): Promise<void> => untracked(() => restore()),
    discover: (provider: ProviderId): Promise<void> => untracked(() => discover(provider)),
  };
}

function identityOnly(session: Session): boolean {
  return session.idToken !== undefined && session.idToken === session.accessToken;
}

function schemeOf(uri: string): string {
  return new URL(uri).protocol.slice(0, -1);
}

function isLoopback(uri: string): boolean {
  const url = new URL(uri);
  return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "[::1]");
}

function isRedirectLink(link: string, redirectUri: string): boolean {
  const bare = (value: string) => value.split(/[?#]/)[0]!.replace(/\/+$/, "").toLowerCase();
  return bare(link) === bare(redirectUri);
}

function addApplePosted(profile: UserInfo, posted: string): void {
  try {
    const value = JSON.parse(posted) as { name?: { firstName?: string; lastName?: string }; email?: string };
    const name = [value.name?.firstName, value.name?.lastName].filter(Boolean).join(" ");
    if (name) profile.name ??= name;
    if (value.email) profile.email ??= value.email;
  } catch {
  }
}

function callbackError(error: string, description: string | null): AuthError {
  if (error === "access_denied" || error === "user_cancelled_authorize") {
    return new AuthError("access_denied", description ?? "the user denied the request");
  }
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
