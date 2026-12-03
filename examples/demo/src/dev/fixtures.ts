export const MOCK_BASE_URL = "http://127.0.0.1:8755";
export const CLIENT_ID = "nsh-auth-sandbox-client";
export const REDIRECT_URI = "nsh.auth.sandbox://callback";
export const MOCK_BASE_URL_STORAGE_KEY = "nsh-auth:mockBaseUrl";
export const SCOPES = ["openid", "profile", "email", "offline_access"];

export const PREVIEW_USERINFO_URL = `${MOCK_BASE_URL}/mock/userinfo`;

export const PREVIEW_CLAIMS: Record<string, unknown> = {
  iss: MOCK_BASE_URL,
  aud: CLIENT_ID,
  sub: "user-1",
  nonce: "preview-nonce",
  exp: 1900000000,
  iat: 1760000000,
  name: "Preview User",
  email: "preview@example.com",
};
