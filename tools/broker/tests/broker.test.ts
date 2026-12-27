import { describe, test, expect, beforeAll, beforeEach, afterAll } from "bun:test";
import { spawn, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createHash, generateKeyPairSync, randomBytes, verify } from "node:crypto";
import http from "node:http";
import { startBroker } from "../server.mjs";
import { startMock } from "../../mock-oauth/server.mjs";

const APP_REDIRECT = "com.example.fake-app://callback";
const PUBLIC_URL = "https://broker.example.invalid";
const GITHUB = { clientId: "fake-github-client", clientSecret: "fake-github-secret" };
const GOOGLE = { clientId: "fake-google-client", clientSecret: "fake-google-secret" };
const appleKeys = generateKeyPairSync("ec", { namedCurve: "P-256" });
const APPLE = {
  teamId: "FAKETEAM00",
  keyId: "FAKEKEY000",
  privateKey: appleKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  clientId: "com.example.fake.service",
  bundleId: "com.example.fake.app",
};

type Call = { method: string; path: string; headers: http.IncomingHttpHeaders; form: Record<string, string>; raw: string };
type Reply = { status?: number; body?: unknown; delayMs?: number };

const calls: Call[] = [];
let reply: Reply = {};
let upstreamBase = "";
let upstream: http.Server;
let broker: Awaited<ReturnType<typeof startBroker>>;
let logs: string[] = [];
let clock = Date.now();

function options(extra: Record<string, unknown> = {}) {
  return {
    github: GITHUB,
    google: GOOGLE,
    apple: APPLE,
    endpoints: {
      githubToken: `${upstreamBase}/github/token`,
      githubApi: `${upstreamBase}/github/api`,
      appleToken: `${upstreamBase}/apple/token`,
      appleRevoke: `${upstreamBase}/apple/revoke`,
      googleToken: `${upstreamBase}/google/token`,
      googleRevoke: `${upstreamBase}/google/revoke`,
    },
    appRedirectUri: APP_REDIRECT,
    publicUrl: PUBLIC_URL,
    now: () => clock,
    log: (line: string) => logs.push(line),
    ...extra,
  };
}

beforeAll(async () => {
  upstream = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      const form = String(req.headers["content-type"]).includes("x-www-form-urlencoded")
        ? Object.fromEntries(new URLSearchParams(raw))
        : {};
      calls.push({ method: req.method!, path: req.url!, headers: req.headers, form, raw });
      const { status = 200, body = { access_token: "fake-access", token_type: "Bearer" }, delayMs = 0 } = reply;
      setTimeout(() => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(typeof body === "string" ? body : JSON.stringify(body));
      }, delayMs);
    });
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  upstreamBase = `http://127.0.0.1:${(upstream.address() as { port: number }).port}`;
  broker = await startBroker(options());
});

beforeEach(() => {
  calls.length = 0;
  logs = [];
  reply = {};
  clock = Date.now();
});

afterAll(async () => {
  await broker.close();
  upstream.closeAllConnections();
  upstream.close();
});

function post(path: string, body: unknown, base = broker.url) {
  return fetch(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, state: `${randomBytes(16).toString("base64url")}.${challenge}` };
}

async function relay(provider: string, params: Record<string, string>, method = "POST") {
  const form = new URLSearchParams(params);
  const url = `${broker.url}/callback/${provider}`;
  return method === "GET"
    ? fetch(`${url}?${form}`, { redirect: "manual" })
    : fetch(url, {
        method,
        redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
}

async function relayCode(provider: string) {
  const { verifier, state } = pkce();
  const res = await relay(provider, { code: "fake-upstream-code", state });
  const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
  return { code, verifier, redirectUri: `${PUBLIC_URL}/callback/${provider}` };
}

function checkAppleSecret(secret: string, subject: string) {
  const [header, claims, signature] = secret.split(".");
  const decode = (part: string) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  expect(decode(header)).toEqual({ alg: "ES256", kid: APPLE.keyId });
  const payload = decode(claims);
  expect(payload.iss).toBe(APPLE.teamId);
  expect(payload.sub).toBe(subject);
  expect(payload.aud).toBe("https://appleid.apple.com");
  expect(payload.iat).toBe(Math.floor(clock / 1000));
  expect(payload.exp - payload.iat).toBe(300);
  const bytes = Buffer.from(signature, "base64url");
  expect(bytes.length).toBe(64);
  const key = { key: appleKeys.publicKey, dsaEncoding: "ieee-p1363" as const };
  expect(verify("sha256", Buffer.from(`${header}.${claims}`), key, bytes)).toBe(true);
}

describe("token exchange and refresh", () => {
  const full = {
    access_token: "fake-access",
    refresh_token: "fake-refresh",
    id_token: "fake-id",
    expires_in: 3600,
    scope: "openid",
    token_type: "Bearer",
  };

  for (const provider of ["github", "google"]) {
    const client = provider === "github" ? GITHUB : GOOGLE;
    for (const spelling of ["snake", "camel"]) {
      test(`${provider} code, ${spelling} case`, async () => {
        reply = { body: full };
        const fields =
          spelling === "snake"
            ? { code_verifier: "fake-verifier", redirect_uri: "app://cb" }
            : { codeVerifier: "fake-verifier", redirectUri: "app://cb" };
        const res = await post("/token", { provider, code: "fake-code", ...fields });
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({
          ...full,
          accessToken: "fake-access",
          refreshToken: "fake-refresh",
          idToken: "fake-id",
          expiresIn: 3600,
        });
        expect(calls[0].path).toBe(`/${provider}/token`);
        expect(calls[0].headers["user-agent"]).toBe("nsh-auth-broker");
        expect(calls[0].form).toEqual({
          grant_type: "authorization_code",
          code: "fake-code",
          code_verifier: "fake-verifier",
          redirect_uri: "app://cb",
          client_id: client.clientId,
          client_secret: client.clientSecret,
        });
      });

      test(`${provider} refresh, ${spelling} case`, async () => {
        const fields = spelling === "snake" ? { refresh_token: "fake-refresh" } : { refreshToken: "fake-refresh" };
        const res = await post("/token", { provider, ...fields });
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({ access_token: "fake-access", accessToken: "fake-access", token_type: "Bearer" });
        expect(calls[0].form).toEqual({
          grant_type: "refresh_token",
          refresh_token: "fake-refresh",
          client_id: client.clientId,
          client_secret: client.clientSecret,
        });
      });
    }
  }

  test("a native Apple code is exchanged with the bundle id and a signed client secret", async () => {
    reply = { body: full };
    const res = await post("/token", { provider: "apple", code: "fake-native-code", native: true });
    expect(res.status).toBe(200);
    const { client_secret, ...form } = calls[0].form;
    expect(form).toEqual({ grant_type: "authorization_code", code: "fake-native-code", client_id: APPLE.bundleId });
    checkAppleSecret(client_secret, APPLE.bundleId);
  });

  test("Apple refresh picks the client the token was issued to", async () => {
    for (const [extra, clientId] of [
      [{}, APPLE.clientId],
      [{ client_id: APPLE.bundleId }, APPLE.bundleId],
      [{ native: true }, APPLE.bundleId],
    ] as const) {
      calls.length = 0;
      const res = await post("/token", { provider: "apple", refresh_token: "fake-refresh", ...extra });
      expect(res.status).toBe(200);
      expect(calls[0].form.client_id).toBe(clientId);
      expect(calls[0].form.grant_type).toBe("refresh_token");
      checkAppleSecret(calls[0].form.client_secret, clientId);
    }
  });

  test("the root path still takes the old Rust body", async () => {
    const res = await post("/", { provider: "github", grant_type: "authorization_code", code: "fake-code", client_id: "ignored" });
    expect(res.status).toBe(200);
    expect(calls[0].form.client_id).toBe(GITHUB.clientId);
  });
});

describe("revoke", () => {
  for (const [path, extra] of [
    ["/revoke", {}],
    ["/token", { grant_type: "revoke" }],
    ["/", { grant_type: "revoke" }],
  ] as const) {
    test(`github through ${path}`, async () => {
      reply = { status: 204, body: "" };
      const res = await post(path, { provider: "github", token: "fake-access", ...extra });
      expect(res.status).toBe(200);
      expect(calls[0].method).toBe("DELETE");
      expect(calls[0].path).toBe(`/github/api/applications/${GITHUB.clientId}/token`);
      expect(calls[0].headers.authorization).toBe(
        `Basic ${Buffer.from(`${GITHUB.clientId}:${GITHUB.clientSecret}`).toString("base64")}`,
      );
      expect(calls[0].headers["user-agent"]).toBe("nsh-auth-broker");
      expect(JSON.parse(calls[0].raw)).toEqual({ access_token: "fake-access" });
    });
  }

  test("github spends a refresh token, then deletes the replacement access token", async () => {
    reply = { body: { access_token: "fake-replacement", token_type: "bearer" } };
    const res = await post("/revoke", { provider: "github", token: "fake-refresh", token_type_hint: "refresh_token" });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({});
    expect(calls.map((call) => call.method)).toEqual(["POST", "DELETE"]);
    expect(calls[0].form.refresh_token).toBe("fake-refresh");
    expect(JSON.parse(calls[1].raw)).toEqual({ access_token: "fake-replacement" });
  });

  test("a dead GitHub refresh token deletes nothing", async () => {
    reply = { body: { error: "bad_refresh_token" } };
    const res = await post("/revoke", { provider: "github", token: "fake-refresh", token_type_hint: "refresh_token" });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_grant");
    expect(calls).toHaveLength(1);
  });

  test("apple sends the signed secret and the hint", async () => {
    reply = { body: "" };
    const res = await post("/revoke", { provider: "apple", token: "fake-refresh", token_type_hint: "refresh_token" });
    expect(res.status).toBe(200);
    expect(calls[0].path).toBe("/apple/revoke");
    const { client_secret, ...form } = calls[0].form;
    expect(form).toEqual({ token: "fake-refresh", token_type_hint: "refresh_token", client_id: APPLE.clientId });
    checkAppleSecret(client_secret, APPLE.clientId);
  });

  test("google sends the token only", async () => {
    reply = { body: "" };
    const res = await post("/revoke", { provider: "google", token: "fake-refresh" });
    expect(res.status).toBe(200);
    expect(calls[0].path).toBe("/google/revoke");
    expect(calls[0].form).toEqual({ token: "fake-refresh" });
  });

  test("a refused revoke is an error", async () => {
    reply = { status: 400, body: { error: "invalid_token" } };
    const res = await post("/revoke", { provider: "google", token: "fake-dead" });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_token");
  });
});

describe("error mapping", () => {
  const cases: [string, string, Reply, number, string][] = [
    ["GitHub bad code", "github", { body: { error: "bad_verification_code" } }, 400, "invalid_grant"],
    ["GitHub bad refresh token", "github", { body: { error: "bad_refresh_token" } }, 400, "invalid_grant"],
    ["GitHub denial", "github", { body: { error: "access_denied" } }, 400, "access_denied"],
    ["Apple invalid grant", "apple", { status: 400, body: { error: "invalid_grant" } }, 400, "invalid_grant"],
    ["Google invalid grant", "google", { status: 400, body: { error: "invalid_grant" } }, 400, "invalid_grant"],
    ["provider failure", "google", { status: 503, body: "down" }, 502, "server_error"],
    ["success without a token", "google", { body: "not json" }, 502, "server_error"],
    ["rate limit", "github", { status: 429, body: { message: "slow down" } }, 429, "temporarily_unavailable"],
  ];

  for (const [name, provider, upstreamReply, status, error] of cases) {
    test(name, async () => {
      reply = upstreamReply;
      const res = await post("/token", { provider, refresh_token: "fake-refresh" });
      expect(res.status).toBe(status);
      const body = await res.json();
      expect(body.error).toBe(error);
      expect(typeof body.error_description).toBe("string");
    });
  }

  test("a slow provider times out as 502", async () => {
    const impatient = await startBroker(options({ timeoutMs: 50 }));
    reply = { delayMs: 500 };
    const res = await post("/token", { provider: "github", code: "fake-code" }, impatient.url);
    expect(res.status).toBe(502);
    expect((await res.json()).error).toBe("temporarily_unavailable");
    await impatient.close();
  });

  test("logs carry the route and status only", async () => {
    await post("/token", { provider: "github", code: "fake-logged-code", code_verifier: "fake-logged-verifier" });
    await relay("google", { code: "fake-logged-code", state: pkce().state }, "GET");
    await Bun.sleep(20);
    expect(logs.join("\n")).not.toContain("fake-");
    expect(logs[0]).toMatch(/^POST \/token -> 200 \d+ms$/);
    expect(logs[1]).toMatch(/^GET \/callback\/google -> 303 \d+ms$/);
  });
});

describe("input validation", () => {
  test("unknown routes and preflights are 404 with no CORS headers", async () => {
    for (const [method, path] of [["GET", "/"], ["GET", "/token"], ["POST", "/other"], ["DELETE", "/token"], ["OPTIONS", "/token"]]) {
      const res = await fetch(`${broker.url}${path}`, { method, headers: { origin: "https://evil.invalid" } });
      expect(res.status).toBe(404);
      expect(res.headers.get("access-control-allow-origin")).toBeNull();
    }
  });

  test("bad bodies never reach the provider", async () => {
    for (const body of [
      "code=x",
      "null",
      "[]",
      { code: "fake-code" },
      { provider: "toString", code: "fake-code" },
      { provider: "github" },
      { provider: "github", grant_type: "authorization_code" },
      { provider: "github", grant_type: "password", code: "fake-code" },
    ]) {
      expect((await post("/token", body)).status).toBe(400);
    }
    expect((await post("/token", { provider: "github", code: "a".repeat(70_000) })).status).toBe(413);
    expect(calls).toHaveLength(0);
  });
});

describe("callback relay", () => {
  for (const provider of ["apple", "google"]) {
    for (const method of ["GET", "POST"]) {
      test(`${provider} ${method} round trip`, async () => {
        const { verifier, state } = pkce();
        const user = JSON.stringify({ name: { firstName: "Fake", lastName: "Person" } });
        const res = await relay(provider, { code: "fake-upstream-code", state, user }, method);
        expect(res.status).toBe(303);
        const location = res.headers.get("location")!;
        expect(location.startsWith(`${APP_REDIRECT}?`)).toBe(true);
        expect(location).not.toContain("fake-upstream-code");
        const target = new URL(location);
        expect(target.searchParams.get("state")).toBe(state);
        expect(target.searchParams.get("user")).toBe(user);
        const code = target.searchParams.get("code")!;
        expect(code.startsWith("relay.")).toBe(true);

        const redirectUri = `${PUBLIC_URL}/callback/${provider}`;
        const exchanged = await post("/token", { provider, code, codeVerifier: verifier, redirectUri });
        expect(exchanged.status).toBe(200);
        expect(calls[0].form.code).toBe("fake-upstream-code");
        expect(calls[0].form.redirect_uri).toBe(redirectUri);
        if (provider === "apple") {
          expect(calls[0].form.client_id).toBe(APPLE.clientId);
          expect(calls[0].form.code_verifier).toBeUndefined();
          checkAppleSecret(calls[0].form.client_secret, APPLE.clientId);
        } else {
          expect(calls[0].form.code_verifier).toBe(verifier);
        }
      });
    }
  }

  test("errors pass through without a code", async () => {
    const { state } = pkce();
    const res = await relay("apple", { error: "user_cancelled_authorize", error_description: "cancelled", code: "fake-code", state });
    const target = new URL(res.headers.get("location")!);
    expect(target.searchParams.get("error")).toBe("user_cancelled_authorize");
    expect(target.searchParams.get("error_description")).toBe("cancelled");
    expect(target.searchParams.get("state")).toBe(state);
    expect(target.searchParams.has("code")).toBe(false);
  });

  test("the redirect target never comes from the request", async () => {
    const { state } = pkce();
    const res = await relay("apple", {
      code: "fake-code",
      state,
      redirect_uri: "https://evil.invalid/steal",
      app_redirect_uri: "https://evil.invalid/steal",
    });
    const location = res.headers.get("location")!;
    expect(location.startsWith(`${APP_REDIRECT}?`)).toBe(true);
    expect(location).not.toContain("evil.invalid");
  });

  test("a state without a challenge is refused", async () => {
    for (const state of ["fake-random", "fake-random.", "fake-random.short", `.${"a".repeat(43)}`]) {
      const res = await relay("apple", { code: "fake-code", state });
      expect(res.status).toBe(400);
      expect(res.headers.get("location")).toBeNull();
    }
  });

  async function refused(body: Record<string, unknown>) {
    const res = await post("/token", body);
    expect(res.status).toBe(400);
    expect(calls).toHaveLength(0);
    return res.json();
  }

  test("wrong or missing verifier", async () => {
    const { code, redirectUri } = await relayCode("apple");
    for (const code_verifier of ["fake-wrong-verifier", undefined]) {
      const body = await refused({ provider: "apple", code, code_verifier, redirect_uri: redirectUri, native: true });
      expect(body.error).toBe("invalid_grant");
    }
  });

  test("expired relay code", async () => {
    const { code, verifier, redirectUri } = await relayCode("apple");
    clock += 300_000;
    const body = await refused({ provider: "apple", code, code_verifier: verifier, redirect_uri: redirectUri });
    expect(body.error).toBe("invalid_grant");
    expect(body.error_description).toContain("expired");
  });

  test("tampered relay code", async () => {
    const { code, verifier, redirectUri } = await relayCode("apple");
    const tampered = code.slice(0, 30) + (code[30] === "A" ? "B" : "A") + code.slice(31);
    for (const bad of [tampered, "relay.", code.slice(0, -8)]) {
      const body = await refused({ provider: "apple", code: bad, code_verifier: verifier, redirect_uri: redirectUri });
      expect(body.error).toBe("invalid_grant");
    }
  });

  test("another provider or another redirect_uri", async () => {
    const { code, verifier, redirectUri } = await relayCode("apple");
    await refused({ provider: "google", code, code_verifier: verifier, redirect_uri: redirectUri });
    await refused({ provider: "apple", code, code_verifier: verifier, redirect_uri: "https://evil.invalid/callback" });
  });

  test("a raw Apple code needs native: true", async () => {
    for (const native of [undefined, false, "true"]) {
      const body = await refused({ provider: "apple", code: "fake-raw-code", native });
      expect(body.error).toBe("invalid_request");
    }
  });
});

describe("main.mjs", () => {
  const mainPath = fileURLToPath(new URL("../main.mjs", import.meta.url));
  const children: ChildProcess[] = [];
  let mock: Awaited<ReturnType<typeof startMock>>;

  beforeAll(async () => {
    mock = await startMock({ port: 0 });
  });
  afterAll(async () => {
    for (const child of children) child.kill("SIGTERM");
    await mock.close();
  });

  function spawnBroker(env: Record<string, string>) {
    const inherited = Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !/^(GITHUB_CLIENT|GOOGLE_CLIENT|APPLE_|BROKER_|APP_REDIRECT)/.test(name)),
    );
    const child = spawn(process.execPath, [mainPath, "--port", "0"], {
      env: { ...inherited, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(child);
    let stdout = "";
    let stderr = "";
    child.stdout!.on("data", (d) => (stdout += d));
    child.stderr!.on("data", (d) => (stderr += d));
    return { child, stdout: () => stdout, stderr: () => stderr };
  }

  function listening(running: ReturnType<typeof spawnBroker>): Promise<string> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no BROKER_URL line: ${running.stderr()}`)), 5000);
      running.child.stdout!.on("data", () => {
        const match = running.stdout().match(/BROKER_URL=(http:\/\/127\.0\.0\.1:\d+)/);
        if (!match) return;
        clearTimeout(timer);
        resolve(match[1]);
      });
    });
  }

  test("GitHub against the mock: authorize, exchange, refresh", async () => {
    const running = spawnBroker({
      GITHUB_CLIENT_SECRET: GITHUB.clientSecret,
      BROKER_CLIENT_ID: GITHUB.clientId,
      BROKER_TOKEN_URL: `${mock.base}/github/login/oauth/access_token`,
    });
    const url = await listening(running);
    const { verifier } = pkce();
    const redirectUri = "http://127.0.0.1:9/callback";
    const query = new URLSearchParams({
      response_type: "code",
      client_id: GITHUB.clientId,
      redirect_uri: redirectUri,
      scope: "read:user offline_access",
      state: "fake-state",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    const authorized = await fetch(`${mock.base}/github/login/oauth/authorize?${query}`, { redirect: "manual" });
    const code = new URL(authorized.headers.get("location")!).searchParams.get("code")!;

    const res = await post("/token", { provider: "github", code, code_verifier: verifier, redirect_uri: redirectUri }, url);
    expect(res.status).toBe(200);
    const token = await res.json();
    const user = await fetch(`${mock.base}/github/api/user`, { headers: { authorization: `Bearer ${token.access_token}` } });
    expect(user.status).toBe(200);

    const refreshed = await post("/token", { provider: "github", refresh_token: token.refresh_token }, url);
    expect(refreshed.status).toBe(200);

    const spent = await post("/token", { provider: "github", code: "fake-never-issued" }, url);
    expect(spent.status).toBe(400);
    expect((await spent.json()).error).toBe("invalid_grant");

    for (const secret of [GITHUB.clientSecret, token.access_token, token.refresh_token, code]) {
      expect(running.stdout() + running.stderr()).not.toContain(secret);
    }
  });

  test("refuses to start when misconfigured, without echoing secrets", async () => {
    const cases: [Record<string, string>, string][] = [
      [{}, "GITHUB_CLIENT_SECRET"],
      [{ GITHUB_CLIENT_ID: GITHUB.clientId }, "GITHUB_CLIENT_SECRET"],
      [{ GOOGLE_CLIENT_SECRET: GOOGLE.clientSecret }, "GOOGLE_CLIENT_ID"],
      [{ APPLE_TEAM_ID: APPLE.teamId }, "APPLE_PRIVATE_KEY"],
      [
        { APPLE_TEAM_ID: APPLE.teamId, APPLE_KEY_ID: APPLE.keyId, APPLE_PRIVATE_KEY: "fake-not-a-pem", APPLE_CLIENT_ID: APPLE.clientId },
        "APPLE_PRIVATE_KEY",
      ],
      [{ GOOGLE_CLIENT_ID: GOOGLE.clientId, GOOGLE_CLIENT_SECRET: GOOGLE.clientSecret, BROKER_RELAY_KEY: "c2hvcnQ=" }, "BROKER_RELAY_KEY"],
    ];
    for (const [env, named] of cases) {
      const running = spawnBroker(env);
      const code = await new Promise((resolve) => running.child.on("close", resolve));
      expect(code).not.toBe(0);
      expect(running.stderr()).toContain(named);
      expect(running.stderr()).not.toContain("fake-google-secret");
      expect(running.stderr()).not.toContain("fake-not-a-pem");
    }
  });
});
