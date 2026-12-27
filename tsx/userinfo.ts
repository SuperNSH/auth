import { AuthError } from "./errors";
import { parseObject, request } from "./http";
import type { ProviderId } from "./providers";
import type { UserInfo } from "./types";

export async function fetchUserInfo(url: string, accessToken: string): Promise<Record<string, unknown>> {
  const reply = await request(url, { headers: { Authorization: `Bearer ${accessToken}`, accept: "application/json" } });
  if (reply.status >= 500) throw new AuthError("server_error", `userinfo returned ${reply.status}`);
  if (!reply.ok) throw new AuthError("unknown", `userinfo failed with status ${reply.status}`);
  const body = parseObject(reply.text);
  if (!body) throw new AuthError("unknown", "userinfo response is not JSON");
  return body;
}

export async function fetchPrimaryEmail(url: string, accessToken: string): Promise<string | undefined> {
  try {
    const reply = await request(url, { headers: { Authorization: `Bearer ${accessToken}`, accept: "application/json" } });
    if (!reply.ok) return undefined;
    const emails = JSON.parse(reply.text) as unknown;
    if (!Array.isArray(emails)) return undefined;
    const primary = emails.find((entry) => isRecord(entry) && entry.primary === true && entry.verified === true);
    return isRecord(primary) && typeof primary.email === "string" ? primary.email : undefined;
  } catch {
    return undefined;
  }
}

export function mapUserInfo(provider: ProviderId, raw: Record<string, unknown>): UserInfo {
  const source = provider === "x" && isRecord(raw.data) ? raw.data : raw;
  const text = (value: unknown): string | undefined => (typeof value === "string" && value ? value : undefined);
  const number = (value: unknown): string | undefined => (typeof value === "number" ? String(value) : undefined);
  const id = text(source.sub) ?? text(source.id) ?? number(source.id) ?? text(source.login);
  if (!id) throw new AuthError("unknown", "no user id in the response");
  const info: UserInfo = { id, raw };
  const name = text(source.name) ?? text(source.username) ?? text(source.login);
  if (name) info.name = name;
  const email = text(source.email);
  if (email) info.email = email;
  const picture = pictureOf(provider, source, id);
  if (picture) info.picture = picture;
  return info;
}

function pictureOf(provider: ProviderId, source: Record<string, unknown>, id: string): string | undefined {
  const text = (value: unknown): string | undefined => (typeof value === "string" && value ? value : undefined);
  if (provider === "facebook") {
    const picture = source.picture;
    if (isRecord(picture) && isRecord(picture.data)) return text(picture.data.url);
    return undefined;
  }
  if (provider === "discord") {
    const avatar = text(source.avatar);
    return avatar ? `https://cdn.discordapp.com/avatars/${id}/${avatar}.png` : undefined;
  }
  return text(source.picture) ?? text(source.avatar_url) ?? text(source.profile_image_url);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
