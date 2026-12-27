export type AuthErrorCode =
  | "access_denied"
  | "state_mismatch"
  | "nonce_mismatch"
  | "expired_code"
  | "invalid_grant"
  | "network"
  | "server_error"
  | "broker_error"
  | "store_error"
  | "no_launcher"
  | "interrupted"
  | "timeout"
  | "unknown";

export class AuthError extends Error {
  readonly code: AuthErrorCode;

  constructor(code: AuthErrorCode, message: string) {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }

  isRetryable(): boolean {
    return this.code === "network" || this.code === "server_error";
  }
}
