import http from "node:http";
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, randomBytes, sign, timingSafeEqual } from "node:crypto";

const ENDPOINTS = {
  githubToken: "https://github.com/login/oauth/access_token",
  githubApi: "https://api.github.com",
  appleToken: "https://appleid.apple.com/auth/token",
  appleRevoke: "https://appleid.apple.com/auth/revoke",
  googleToken: "https://oauth2.googleapis.com/token",
  googleRevoke: "https://oauth2.googleapis.com/revoke",
};
const APPLE_AUDIENCE = "https://appleid.apple.com";
const BODY_LIMIT = 64 * 1024;
const RELAY_PREFIX = "relay.";
const RELAY_TTL_SECONDS = 300;
const RELAY_STATE = /^.+\.([A-Za-z0-9_-]{43})$/;
const GITHUB_GRANT_ERRORS = new Set(["bad_verification_code", "bad_refresh_token"]);
const TOKEN_FIELDS = [
  ["access_token", "accessToken"],
  ["refresh_token", "refreshToken"],
  ["id_token", "idToken"],
  ["expires_in", "expiresIn"],
  ["scope"],
  ["token_type"],
];

class Failure extends Error {
  constructor(status, error, description) {
    super(description);
    this.status = status;
    this.error = error;
  }
}

export async function startBroker(options = {}) {
  const config = configure(options);
  const server = http.createServer((req, res) => {
    serve(req, res, config).catch(() => res.destroy());
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(options.port ?? 0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        server,
        port,
        url: `http://127.0.0.1:${port}`,
        providers: Object.keys(config.providers),
        close: () =>
          new Promise((done) => {
            server.close(() => done());
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

function configure({ github, apple, google, endpoints, appRedirectUri, publicUrl, relayKey, timeoutMs, now, log }) {
  const providers = {};
  for (const [name, settings] of [["github", github], ["google", google]]) {
    if (!settings) continue;
    if (!settings.clientId || !settings.clientSecret) {
      const prefix = name.toUpperCase();
      throw new Error(`broker: ${prefix}_CLIENT_ID and ${prefix}_CLIENT_SECRET must both be set.`);
    }
    providers[name] = settings;
  }
  if (apple) providers.apple = configureApple(apple);
  if (Object.keys(providers).length === 0) {
    throw new Error(
      "broker: no provider is configured; set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET, or the APPLE_* variables.",
    );
  }
  if (appRedirectUri && !URL.canParse(appRedirectUri)) throw new Error("broker: APP_REDIRECT_URI is not an absolute URI.");
  if (publicUrl && !URL.canParse(publicUrl)) throw new Error("broker: BROKER_PUBLIC_URL is not an absolute URL.");
  const key = relayKey ? Buffer.from(relayKey, "base64") : randomBytes(32);
  if (key.length !== 32) throw new Error("broker: BROKER_RELAY_KEY must be 32 bytes, base64 encoded.");

  return {
    providers,
    endpoints: { ...ENDPOINTS, ...endpoints },
    appRedirectUri,
    publicUrl: publicUrl?.replace(/\/+$/, ""),
    relayKey: key,
    timeoutMs: timeoutMs ?? 10_000,
    now: now ?? Date.now,
    log: log ?? ((message) => console.log(message)),
  };
}

function configureApple({ teamId, keyId, privateKey, clientId, bundleId }) {
  if (!teamId || !keyId || !privateKey || !(clientId || bundleId)) {
    throw new Error("broker: Apple needs APPLE_TEAM_ID, APPLE_KEY_ID, APPLE_PRIVATE_KEY and APPLE_CLIENT_ID or APPLE_BUNDLE_ID.");
  }
  let key;
  try {
    key = createPrivateKey(privateKey.replaceAll("\\n", "\n"));
  } catch {
    throw new Error("broker: APPLE_PRIVATE_KEY is not a PEM private key.");
  }
  if (key.export({ format: "jwk" }).crv !== "P-256") {
    throw new Error("broker: APPLE_PRIVATE_KEY must be a P-256 key.");
  }
  return { teamId, keyId, key, clientId, bundleId };
}

async function serve(req, res, config) {
  const started = Date.now();
  const url = new URL(req.url, "http://127.0.0.1");
  const relay = url.pathname.match(/^\/callback\/(apple|google)$/);
  const known =
    (req.method === "POST" && ["/", "/token", "/revoke"].includes(url.pathname)) ||
    (relay && (req.method === "GET" || req.method === "POST"));
  if (!known) return sendError(res, new Failure(404, "invalid_request", "no such route."));

  try {
    if (relay) await relayCallback(req, res, url, relay[1], config);
    else sendJson(res, 200, await grant(req, url.pathname, config));
  } catch (error) {
    sendError(res, error instanceof Failure ? error : new Failure(500, "server_error", "internal error."));
  }
  config.log(`${req.method} ${url.pathname} -> ${res.statusCode} ${Date.now() - started}ms`);
}

async function grant(req, path, config) {
  const body = await readJson(req);
  const provider = body.provider;
  if (typeof provider !== "string" || !Object.hasOwn(config.providers, provider)) {
    throw new Failure(400, "invalid_request", "provider is missing or not configured on this broker.");
  }
  const type =
    path === "/revoke"
      ? "revoke"
      : (field(body, "grant_type") ??
        (field(body, "code") ? "authorization_code" : field(body, "refresh_token", "refreshToken") ? "refresh_token" : undefined));
  if (type === "authorization_code") return exchangeCode(config, provider, body);
  if (type === "refresh_token") return refresh(config, provider, body);
  if (type === "revoke") return revoke(config, provider, body);
  if (type === undefined) throw new Failure(400, "invalid_request", "code or refresh_token is required.");
  throw new Failure(400, "unsupported_grant_type", "grant_type must be authorization_code, refresh_token or revoke.");
}

async function exchangeCode(config, provider, body) {
  let code = field(body, "code");
  if (!code) throw new Failure(400, "invalid_request", "code is required.");
  const verifier = field(body, "code_verifier", "codeVerifier");
  const redirectUri = field(body, "redirect_uri", "redirectUri");
  const relayed = code.startsWith(RELAY_PREFIX);
  if (relayed) code = redeemRelayCode(config, provider, code, verifier, redirectUri);

  const params = { grant_type: "authorization_code", code };
  if (provider === "apple") {
    if (!relayed && body.native !== true) {
      throw new Failure(400, "invalid_request", "a raw Apple code is accepted only with native: true.");
    }
    if (relayed && redirectUri) params.redirect_uri = redirectUri;
    return requestToken(config, provider, params, !relayed);
  }
  if (redirectUri) params.redirect_uri = redirectUri;
  if (verifier) params.code_verifier = verifier;
  return requestToken(config, provider, params);
}

async function refresh(config, provider, body) {
  const refreshToken = field(body, "refresh_token", "refreshToken");
  if (!refreshToken) throw new Failure(400, "invalid_request", "refresh_token is required.");
  const params = { grant_type: "refresh_token", refresh_token: refreshToken };
  return requestToken(config, provider, params, provider === "apple" && isNativeApple(config, body));
}

async function requestToken(config, provider, params, native) {
  const reply = await callProvider(config, config.endpoints[`${provider}Token`], {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...credentials(config, provider, native), ...params }).toString(),
  });
  const token = reply.body;
  if (typeof token?.access_token !== "string" || !token.access_token) {
    throw new Failure(502, "server_error", "the provider answered without an access token.");
  }
  const result = {};
  for (const [name, alias] of TOKEN_FIELDS) {
    let value = token[name];
    if (value === undefined || value === null || value === "") continue;
    if (name === "expires_in") value = Number(value);
    result[name] = value;
    if (alias) result[alias] = value;
  }
  return result;
}

async function revoke(config, provider, body) {
  const token = field(body, "token");
  if (!token) throw new Failure(400, "invalid_request", "token is required.");
  const hint = field(body, "token_type_hint");

  if (provider === "github") {
    let accessToken = token;
    if (hint === "refresh_token") {
      const spent = await requestToken(config, provider, { grant_type: "refresh_token", refresh_token: token });
      accessToken = spent.access_token;
    }
    const { clientId, clientSecret } = config.providers.github;
    await callProvider(config, `${config.endpoints.githubApi}/applications/${encodeURIComponent(clientId)}/token`, {
      method: "DELETE",
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ access_token: accessToken }),
    });
    return {};
  }

  const params = { token };
  if (provider === "apple") {
    Object.assign(params, credentials(config, provider, isNativeApple(config, body)));
    if (hint === "access_token" || hint === "refresh_token") params.token_type_hint = hint;
  }
  await callProvider(config, config.endpoints[`${provider}Revoke`], {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });
  return {};
}

function isNativeApple(config, body) {
  const { clientId, bundleId } = config.providers.apple;
  return body.native === true || !clientId || (Boolean(bundleId) && body.client_id === bundleId);
}

function credentials(config, provider, native) {
  const settings = config.providers[provider];
  if (provider !== "apple") return { client_id: settings.clientId, client_secret: settings.clientSecret };
  const clientId = native ? settings.bundleId : settings.clientId;
  if (!clientId) {
    throw new Failure(400, "invalid_request", `${native ? "APPLE_BUNDLE_ID" : "APPLE_CLIENT_ID"} is not configured on this broker.`);
  }
  return { client_id: clientId, client_secret: appleClientSecret(settings, clientId, config.now()) };
}

function appleClientSecret({ teamId, keyId, key }, clientId, nowMs) {
  const iat = Math.floor(nowMs / 1000);
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = `${encode({ alg: "ES256", kid: keyId })}.${encode({ iss: teamId, iat, exp: iat + 300, aud: APPLE_AUDIENCE, sub: clientId })}`;
  const signature = sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
  return `${input}.${signature.toString("base64url")}`;
}

async function callProvider(config, url, init) {
  let response;
  let text;
  try {
    response = await fetch(url, {
      ...init,
      headers: { accept: "application/json", "user-agent": "nsh-auth-broker", ...init.headers },
      redirect: "error",
      signal: AbortSignal.timeout(config.timeoutMs),
    });
    text = await response.text();
  } catch {
    throw new Failure(502, "temporarily_unavailable", "could not reach the provider.");
  }
  if (response.status >= 500) throw new Failure(502, "server_error", "the provider failed.");

  let body = null;
  try {
    body = JSON.parse(text);
  } catch {
    body = null;
  }
  if (typeof body?.error === "string") {
    const code = GITHUB_GRANT_ERRORS.has(body.error) ? "invalid_grant" : body.error;
    const description = typeof body.error_description === "string" ? body.error_description : "the provider refused the request.";
    throw new Failure(response.status >= 400 ? response.status : 400, code, description);
  }
  if (!response.ok) {
    const code = response.status === 429 ? "temporarily_unavailable" : "invalid_request";
    throw new Failure(response.status, code, "the provider refused the request.");
  }
  return { body };
}

async function relayCallback(req, res, url, provider, config) {
  if (!Object.hasOwn(config.providers, provider) || !config.appRedirectUri) {
    throw new Failure(404, "invalid_request", "this callback relay is not configured.");
  }
  let params = url.searchParams;
  if (req.method === "POST") {
    if (!String(req.headers["content-type"]).startsWith("application/x-www-form-urlencoded")) {
      throw new Failure(400, "invalid_request", "the callback body must be form encoded.");
    }
    params = new URLSearchParams(await readBody(req));
  }

  const state = params.get("state");
  const challenge = state?.match(RELAY_STATE)?.[1];
  if (!challenge) throw new Failure(400, "invalid_request", "state carries no code challenge.");

  const target = new URL(config.appRedirectUri);
  target.searchParams.set("state", state);
  const code = params.get("code");
  const failed = params.has("error");
  if (!failed && !code) throw new Failure(400, "invalid_request", "the callback carries neither code nor error.");
  if (!failed) target.searchParams.set("code", sealRelayCode(config, { code, challenge, provider }));
  for (const name of ["error", "error_description", "user"]) {
    if (params.has(name)) target.searchParams.set(name, params.get(name));
  }

  res.writeHead(303, { location: target.toString(), "cache-control": "no-store", "referrer-policy": "no-referrer" });
  res.end();
}

function sealRelayCode(config, grant) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", config.relayKey, iv, { authTagLength: 16 });
  const exp = Math.floor(config.now() / 1000) + RELAY_TTL_SECONDS;
  const sealed = Buffer.concat([cipher.update(JSON.stringify({ ...grant, exp })), cipher.final()]);
  return RELAY_PREFIX + Buffer.concat([iv, sealed, cipher.getAuthTag()]).toString("base64url");
}

function openRelayCode(config, value) {
  try {
    const data = Buffer.from(value.slice(RELAY_PREFIX.length), "base64url");
    const decipher = createDecipheriv("aes-256-gcm", config.relayKey, data.subarray(0, 12), { authTagLength: 16 });
    decipher.setAuthTag(data.subarray(-16));
    return JSON.parse(Buffer.concat([decipher.update(data.subarray(12, -16)), decipher.final()]).toString("utf8"));
  } catch {
    throw new Failure(400, "invalid_grant", "the relay code is not valid.");
  }
}

function redeemRelayCode(config, provider, value, verifier, redirectUri) {
  const grant = openRelayCode(config, value);
  if (config.now() / 1000 >= grant.exp) throw new Failure(400, "invalid_grant", "the relay code has expired.");
  if (grant.provider !== provider) throw new Failure(400, "invalid_grant", "the relay code belongs to another provider.");
  const actual = Buffer.from(createHash("sha256").update(verifier ?? "").digest("base64url"));
  const expected = Buffer.from(grant.challenge);
  if (!verifier || actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new Failure(400, "invalid_grant", "code_verifier does not match.");
  }
  if (config.publicUrl && redirectUri !== `${config.publicUrl}/callback/${provider}`) {
    throw new Failure(400, "invalid_grant", "redirect_uri is not this broker's callback URL.");
  }
  return grant.code;
}

function field(body, ...names) {
  for (const name of names) {
    if (typeof body[name] === "string" && body[name]) return body[name];
  }
  return undefined;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size <= BODY_LIMIT) chunks.push(chunk);
    });
    req.on("end", () => {
      if (size > BODY_LIMIT) reject(new Failure(413, "invalid_request", "body too large."));
      else resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", reject);
  });
}

async function readJson(req) {
  const raw = await readBody(req);
  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    body = null;
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Failure(400, "invalid_request", "body must be a JSON object.");
  }
  return body;
}

function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

function sendError(res, { status, error, message }) {
  sendJson(res, status, { error, error_description: message });
}
