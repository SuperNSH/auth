import { AuthError } from "./errors";

export const REQUEST_TIMEOUT_MS = 30_000;

export interface Reply {
  url: string;
  status: number;
  ok: boolean;
  text: string;
}

export function redact(text: string): string {
  return text.replace(/(https?:\/\/[^\s?#"'()<>]*)[?#][^\s"'()<>]*/g, "$1");
}

export async function request(url: string, init: RequestInit = {}, timeoutMs: number = REQUEST_TIMEOUT_MS): Promise<Reply> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new AuthError("network", `no answer from ${redact(url)} within ${timeoutMs} ms`));
    }, timeoutMs);
  });
  const answered = (async (): Promise<Reply> => {
    try {
      const response = await fetch(url, { ...init, signal: controller.signal });
      return { url, status: response.status, ok: response.ok, text: response.status === 204 ? "" : await response.text() };
    } catch (error) {
      throw new AuthError("network", `request failed: ${redact(String(error))}`);
    }
  })();
  try {
    return await Promise.race([answered, expired]);
  } finally {
    clearTimeout(timer);
  }
}

export function parseObject(text: string): Record<string, unknown> | null {
  try {
    const value = JSON.parse(text) as unknown;
    return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}
