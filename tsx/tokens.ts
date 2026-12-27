import { AuthError, type AuthErrorCode } from "./errors";
import { parseObject, request, type Reply } from "./http";
import type { ProviderConfig } from "./providers";

export interface TokenResponse {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  expiresAt: number;
  scope: string;
}

export interface ExchangeOptions {
  config: ProviderConfig;
  clientId: string;
  redirectUri: string;
  code: string;
  codeVerifier?: string;
  relayed?: boolean;
  brokerUrl?: string;
  nowMs: () => number;
  fallbackScope: string;
}

export interface RefreshOptions {
  config: ProviderConfig;
  clientId: string;
  refreshToken: string;
  brokerUrl?: string;
  nowMs: () => number;
  fallbackScope: string;
}

export interface RevokeOptions {
  config: ProviderConfig;
  brokerUrl?: string;
  clientId?: string;
  token: string;
  tokenTypeHint?: "access_token" | "refresh_token";
}

type Grant = "code" | "refresh";

function brokerBase(config: ProviderConfig, brokerUrl: string | undefined): string {
  if (!brokerUrl) {
    throw new AuthError("broker_error", `${config.id} needs brokerUrl: its client secret must never live in the app`);
  }
  return brokerUrl.replace(/\/+$/, "").replace(/\/token$/, "");
}

export async function exchangeCode(options: ExchangeOptions): Promise<TokenResponse> {
  const provider = options.config;
  const verifier = provider.usePkce || options.relayed ? options.codeVerifier : undefined;
  if (provider.needsBroker) {
    const reply = await postJson(`${brokerBase(provider, options.brokerUrl)}/token`, {
      provider: provider.id,
      code: options.code,
      ...(verifier ? { codeVerifier: verifier } : {}),
      redirectUri: options.redirectUri,
    });
    return fromBroker(reply, "code", options.nowMs, options.fallbackScope);
  }
  if (!provider.tokenUrl) throw new AuthError("unknown", `${provider.id} has no token endpoint`);
  if (provider.tokenMethod === "GET") {
    const url = new URL(provider.tokenUrl);
    url.searchParams.set("client_id", options.clientId);
    url.searchParams.set("redirect_uri", options.redirectUri);
    url.searchParams.set("code", options.code);
    if (verifier) url.searchParams.set("code_verifier", verifier);
    const reply = await request(url.toString(), { method: "GET", headers: { accept: "application/json" } });
    return fromDirect(reply, "code", options.nowMs, options.fallbackScope);
  }
  const form = new URLSearchParams();
  form.set("grant_type", "authorization_code");
  form.set("code", options.code);
  form.set("redirect_uri", options.redirectUri);
  form.set("client_id", options.clientId);
  if (verifier) form.set("code_verifier", verifier);
  return fromDirect(await postForm(provider.tokenUrl, form), "code", options.nowMs, options.fallbackScope);
}

export async function refreshTokens(options: RefreshOptions): Promise<TokenResponse> {
  const provider = options.config;
  if (provider.needsBroker) {
    const reply = await postJson(`${brokerBase(provider, options.brokerUrl)}/token`, {
      provider: provider.id,
      refreshToken: options.refreshToken,
    });
    return fromBroker(reply, "refresh", options.nowMs, options.fallbackScope);
  }
  if (!provider.tokenUrl) throw new AuthError("unknown", `${provider.id} has no token endpoint`);
  const form = new URLSearchParams();
  form.set("grant_type", "refresh_token");
  form.set("refresh_token", options.refreshToken);
  form.set("client_id", options.clientId);
  return fromDirect(await postForm(provider.tokenUrl, form), "refresh", options.nowMs, options.fallbackScope);
}

export async function revokeToken(options: RevokeOptions): Promise<void> {
  const provider = options.config;
  if (provider.needsBroker) {
    const reply = await postJson(`${brokerBase(provider, options.brokerUrl)}/revoke`, {
      provider: provider.id,
      token: options.token,
      ...(options.tokenTypeHint ? { token_type_hint: options.tokenTypeHint } : {}),
    });
    if (reply.status >= 500) throw new AuthError("server_error", `revoke returned ${reply.status}`);
    if (!reply.ok) throw new AuthError("broker_error", `broker returned status ${reply.status}`);
    return;
  }
  if (!provider.revokeUrl) return;
  let reply: Reply;
  if (provider.revokeMethod === "DELETE") {
    reply = await request(provider.revokeUrl, {
      method: "DELETE",
      headers: { authorization: `Bearer ${options.token}`, accept: "application/json" },
    });
  } else {
    const form = new URLSearchParams();
    form.set("token", options.token);
    if (provider.id !== "google") {
      if (options.tokenTypeHint) form.set("token_type_hint", options.tokenTypeHint);
      if (options.clientId) form.set("client_id", options.clientId);
    }
    reply = await postForm(provider.revokeUrl, form);
  }
  if (reply.status >= 500) throw new AuthError("server_error", `revoke returned ${reply.status}`);
  if (!reply.ok) throw new AuthError("unknown", `revoke failed with status ${reply.status}`);
}

function response(
  body: Record<string, unknown>,
  accessToken: string,
  names: { refresh: string; id: string; expires: string },
  nowMs: () => number,
  fallbackScope: string,
): TokenResponse {
  const expiresIn = body[names.expires];
  const refreshToken = body[names.refresh];
  const idToken = body[names.id];
  return {
    accessToken,
    refreshToken: typeof refreshToken === "string" ? refreshToken : undefined,
    idToken: typeof idToken === "string" ? idToken : undefined,
    expiresAt: typeof expiresIn === "number" && expiresIn > 0 ? nowMs() + expiresIn * 1000 : 0,
    scope: typeof body.scope === "string" && body.scope ? body.scope : fallbackScope,
  };
}

function fromDirect(reply: Reply, grant: Grant, nowMs: () => number, fallbackScope: string): TokenResponse {
  if (reply.status >= 500) throw new AuthError("server_error", `${reply.url.split("?")[0]} returned ${reply.status}`);
  const body = parseObject(reply.text);
  if (!body) throw new AuthError("unknown", `the token endpoint returned ${reply.status} and no JSON`);
  if (!reply.ok || typeof body.access_token !== "string") throw tokenError(body, grant, "unknown", reply.status);
  return response(body, body.access_token, { refresh: "refresh_token", id: "id_token", expires: "expires_in" }, nowMs, fallbackScope);
}

function fromBroker(reply: Reply, grant: Grant, nowMs: () => number, fallbackScope: string): TokenResponse {
  if (reply.status >= 500) throw new AuthError("server_error", `broker returned status ${reply.status}`);
  const body = parseObject(reply.text);
  if (!body) throw new AuthError("broker_error", `broker returned status ${reply.status} and no JSON`);
  if (!reply.ok) {
    const { code } = tokenError(body, grant, "broker_error", reply.status);
    throw new AuthError(code, `broker returned status ${reply.status}`);
  }
  if (typeof body.accessToken !== "string") {
    throw new AuthError("broker_error", "the broker response has no accessToken");
  }
  return response(body, body.accessToken, { refresh: "refreshToken", id: "idToken", expires: "expiresIn" }, nowMs, fallbackScope);
}

function tokenError(body: Record<string, unknown>, grant: Grant, fallback: AuthErrorCode, status: number): AuthError {
  const error = typeof body.error === "string" ? body.error : "";
  const description = typeof body.error_description === "string" ? body.error_description : "";
  if (error === "invalid_grant") {
    const expired = grant === "code" && /expired/i.test(description);
    return new AuthError(expired ? "expired_code" : "invalid_grant", description || error);
  }
  if (error === "access_denied") return new AuthError("access_denied", description || error);
  return new AuthError(fallback, description || error || `the token request failed with status ${status}`);
}

function postForm(url: string, form: URLSearchParams): Promise<Reply> {
  return request(url, {
    method: "POST",
    body: form.toString(),
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
  });
}

function postJson(url: string, payload: Record<string, unknown>): Promise<Reply> {
  return request(url, {
    method: "POST",
    body: JSON.stringify(payload),
    headers: { "content-type": "application/json", accept: "application/json" },
  });
}
