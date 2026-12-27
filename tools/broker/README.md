# tools/broker: nsh-auth reference token broker

A small server that the app owner runs. It holds the client secrets for GitHub,
Apple and Google, so no secret ships inside an app. The Rust and TypeScript
cores use the same contract.

The broker has no storage. It binds `127.0.0.1` only, so put it behind a
reverse proxy with TLS for real use. Its logs hold only the method, route,
status and time. They never hold tokens, codes or secrets.

## Run

```sh
export GITHUB_CLIENT_ID=… GITHUB_CLIENT_SECRET=…
node tools/broker/main.mjs --port 0
```

The broker prints `BROKER_URL=http://127.0.0.1:<port>`. Without `--port` it
uses port `8756`. `--port 0` picks a free port.

## Environment variables

Set at least one provider. A half-configured provider stops the broker at start.

| Variable | Meaning |
| --- | --- |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth app |
| `APPLE_TEAM_ID`, `APPLE_KEY_ID` | Apple developer team id and key id |
| `APPLE_PRIVATE_KEY` | the `.p8` key as PEM text; `\n` escapes are accepted |
| `APPLE_CLIENT_ID` | Services ID, for the web flow through the relay |
| `APPLE_BUNDLE_ID` | client id for native iOS and macOS codes |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | a Google **web** client |
| `APP_REDIRECT_URI` | where the callback relay sends the browser; the relay is off without it |
| `BROKER_PUBLIC_URL` | the public base URL of the broker; when set, relayed exchanges must use its callback URL as `redirect_uri` |
| `BROKER_RELAY_KEY` | 32 random bytes in base64; random per process when unset |
| `BROKER_TOKEN_URL` | replaces GitHub's token endpoint, for the local mock |
| `BROKER_GITHUB_API_URL` | replaces `https://api.github.com` |
| `BROKER_CLIENT_ID` | old name for `GITHUB_CLIENT_ID`, still read |

Set `BROKER_RELAY_KEY` if you run more than one process, or if sign-ins must
survive a restart.

For the local mock (`tools/mock-oauth`), set `GITHUB_CLIENT_SECRET` to any
fake value, `GITHUB_CLIENT_ID` to the sandbox id and
`BROKER_TOKEN_URL=http://127.0.0.1:8755/github/login/oauth/access_token`.

## POST /token

The body is a JSON object, up to 64 KiB.

| Field | Meaning |
| --- | --- |
| `provider` | `github`, `apple` or `google`; required |
| `grant_type` | `authorization_code`, `refresh_token` or `revoke`; defaults from `code` or `refresh_token` |
| `code`, `code_verifier`, `redirect_uri` | code exchange |
| `refresh_token` | refresh |
| `token`, `token_type_hint` | revoke |
| `client_id`, `native` | Apple only: choose the bundle id over the Services ID |

`codeVerifier`, `redirectUri` and `refreshToken` are accepted too. The broker
always sends its own client ids to the providers.

For Apple refresh and revoke, the broker uses the bundle id when `native` is
`true`, when `client_id` equals `APPLE_BUNDLE_ID`, or when there is no Services
ID. Otherwise it uses the Services ID.

A success is status 200. Absent fields are left out. The camel case copies are
for older TypeScript clients.

```json
{
  "access_token": "…", "refresh_token": "…", "id_token": "…",
  "expires_in": 3600, "scope": "…", "token_type": "Bearer",
  "accessToken": "…", "refreshToken": "…", "idToken": "…", "expiresIn": 3600
}
```

A failure has a non-2xx status and this body:

```json
{ "error": "invalid_grant", "error_description": "…" }
```

- Provider error codes such as `invalid_grant` and `access_denied` pass through.
- GitHub reports errors with status 200. The broker answers 400. It renames
  `bad_verification_code` and `bad_refresh_token` to `invalid_grant`.
- A provider 5xx, or an answer without an access token, is 502 `server_error`.
- A provider that cannot be reached in 10 seconds is 502
  `temporarily_unavailable`.

## POST /revoke

```json
{ "provider": "apple", "token": "…", "token_type_hint": "refresh_token" }
```

Success is 200 with `{}`. `grant_type: "revoke"` on `/token` or on `/` does the
same. `/` accepts everything `/token` does, for older Rust clients.

GitHub has no call that revokes a refresh token. With
`token_type_hint: "refresh_token"`, the broker first spends the refresh token,
which ends the old pair. It then deletes the new access token and throws the new
refresh token away. Without that hint, `token` must be an access token.

## Callback relay

`GET` and `POST` `/callback/apple` and `/callback/google`.

Apple accepts only HTTPS return URLs and sends the result as a form `POST`. The
relay receives it and answers `303` to `APP_REDIRECT_URI`. The target never
comes from the request.

1. The app makes a PKCE verifier. It sends
   `state=<random>.<base64url(SHA-256(verifier))>` and
   `redirect_uri=<BROKER_PUBLIC_URL>/callback/<provider>` to the provider. For
   Google it also sends `code_challenge` with `code_challenge_method=S256`.
2. The relay passes on `state`, `error`, `error_description` and Apple's `user`.
   It replaces the provider's code with an encrypted `relay.…` code that lasts
   300 seconds. A `state` without a challenge is refused.
3. The app sends that code, the verifier and the same `redirect_uri` to
   `/token`. The broker checks them, then exchanges the provider's code.

This gives Apple's flow PKCE, which Apple does not have itself. Apple reports a
cancelled sign-in as `error=user_cancelled_authorize`.

A raw Apple code is accepted only with `native: true`.

Register `<BROKER_PUBLIC_URL>/callback/apple` as a Return URL on the Services
ID, and `<BROKER_PUBLIC_URL>/callback/google` as a redirect URI on the Google web
client. GitHub does not use the relay.

## Web apps

The broker sends no CORS headers. A web app must reach it on its own origin,
for example through a reverse proxy.

## Tests

```sh
cd tools/broker && bun test
```

The tests use fake providers on `127.0.0.1` and the mock in
`tools/mock-oauth`.
