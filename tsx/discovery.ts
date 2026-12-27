import { AuthError } from "./errors";
import { parseObject, request } from "./http";
import type { ProviderConfig } from "./providers";

function secure(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") return true;
  return parsed.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(parsed.hostname);
}

export async function discoverOidc(issuer: string): Promise<ProviderConfig> {
  if (!secure(issuer)) throw new AuthError("unknown", "the issuer must use https");
  const base = issuer.replace(/\/+$/, "");
  const reply = await request(`${base}/.well-known/openid-configuration`, { headers: { accept: "application/json" } });
  if (reply.status >= 500) throw new AuthError("server_error", `discovery returned ${reply.status}`);
  if (!reply.ok) throw new AuthError("unknown", `discovery returned ${reply.status}`);
  const document = parseObject(reply.text);
  if (!document) throw new AuthError("unknown", "discovery did not return JSON");
  const field = (name: string): string | null => {
    const value = document[name];
    if (typeof value !== "string") return null;
    if (!secure(value)) throw new AuthError("unknown", `discovery ${name} is not https`);
    return value;
  };
  const required = (name: string): string => {
    const value = field(name);
    if (!value) throw new AuthError("unknown", `discovery has no ${name}`);
    return value;
  };
  const published = required("issuer");
  if (published.replace(/\/+$/, "") !== base) {
    throw new AuthError("unknown", "discovery issuer does not match the configured issuer");
  }
  return {
    id: "oidc",
    authorizeUrl: required("authorization_endpoint"),
    tokenUrl: required("token_endpoint"),
    tokenMethod: "POST",
    userinfoUrl: field("userinfo_endpoint"),
    revokeUrl: field("revocation_endpoint"),
    jwksUrl: required("jwks_uri"),
    issuer: published,
    defaultScopes: ["openid", "profile", "email", "offline_access"],
    usePkce: true,
    wantsNonce: true,
    needsBroker: false,
  };
}
